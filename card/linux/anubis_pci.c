// SPDX-License-Identifier: MIT
/*
 * anubis_pci.c — driver for the Anubis proof-of-work card.
 *
 * The same driver binds to the real FPGA and to the virtual card: the QEMU
 * stand-in (card/qemu) and the Verilator vfio-user device (beyond/sim) both
 * expose the BAR0 map in anubis_pci.h.
 *
 * probe() maps BAR0, runs the SHA-256 self-test and creates /dev/anubis_pci.
 * Userspace then submits jobs with ANUBIS_IOC_RUN and loads HashX programs
 * with ANUBIS_IOC_LOAD_PROGRAM — that is the "write code for the chip" path.
 */
#include <linux/module.h>
#include <linux/pci.h>
#include <linux/io.h>
#include <linux/delay.h>
#include <linux/string.h>
#include <linux/fs.h>
#include <linux/cdev.h>
#include <linux/device.h>
#include <linux/uaccess.h>
#include <linux/mutex.h>
#include <linux/version.h>
#include "anubis_pci.h"

#define DRV_NAME "anubis_pci"
#define WAIT_MS  30000

struct anubis_card {
    struct pci_dev *pdev;
    void __iomem *bar;
    struct cdev cdev;
    dev_t devt;
    struct class *class;
    struct mutex lock;
};

static struct anubis_card *anubis_card;

static int anubis_self_test(struct pci_dev *pdev, void __iomem *bar,
                            const char *msg, u64 nonce)
{
    size_t len = strlen(msg);
    int words = DIV_ROUND_UP(len, 4);
    int i, t, rc = 0;
    u32 status, lz, id;
    u8 digest[32];
    char hex[65];

    id = readl(bar + ANUBIS_REG_ID);
    dev_info(&pdev->dev, "anubis: BAR0 id=%08x\n", id);
    if (id != ANUBIS_ID) {
        dev_err(&pdev->dev, "anubis: unexpected id %08x\n", id);
        return -ENODEV;
    }

    writel((u32)len, bar + ANUBIS_REG_CH_LEN);
    writel(0, bar + ANUBIS_REG_CH_INDEX);
    for (i = 0; i < words; i++) {
        u32 w = 0;
        size_t n = min_t(size_t, 4, len - 4 * i);
        memcpy(&w, msg + 4 * i, n);
        writel(w, bar + ANUBIS_REG_CH_DATA);
    }
    writel(lower_32_bits(nonce), bar + ANUBIS_REG_NONCE_LO);
    writel(upper_32_bits(nonce), bar + ANUBIS_REG_NONCE_HI);
    writel(0, bar + ANUBIS_REG_DIFF);
    dev_info(&pdev->dev, "anubis: start challenge=\"%s\" nonce=%016llx\n",
             msg, nonce);
    writel(ANUBIS_CTRL_START, bar + ANUBIS_REG_CTRL);

    status = 0;
    for (t = 0; t < 5000; t++) {
        status = readl(bar + ANUBIS_REG_STATUS);
        if (status & ANUBIS_STATUS_DONE)
            break;
        msleep(1);
    }
    if (!(status & ANUBIS_STATUS_DONE)) {
        dev_err(&pdev->dev, "anubis: timeout, status=%08x\n", status);
        return -ETIMEDOUT;
    }

    lz = (status >> ANUBIS_STATUS_LZ_SHIFT) & ANUBIS_STATUS_LZ_MASK;
    for (i = 0; i < 8; i++) {
        u32 v = readl(bar + ANUBIS_REG_RESULT(i));
        digest[4*i + 0] = v & 0xff;
        digest[4*i + 1] = (v >> 8) & 0xff;
        digest[4*i + 2] = (v >> 16) & 0xff;
        digest[4*i + 3] = (v >> 24) & 0xff;
    }
    bin2hex(hex, digest, 32);
    dev_info(&pdev->dev,
             "anubis: done=1 hit=%d lz=%u digest=%s\n",
             !!(status & ANUBIS_STATUS_HIT), lz, hex);
    return rc;
}

/* ---- hardware job submission ------------------------------------------- */
static int anubis_hw_run(struct anubis_card *card, struct anubis_job *job,
                         struct anubis_result *res)
{
    void __iomem *bar = card->bar;
    u32 status = 0, v;
    int i, t;

    if (job->algo > ANUBIS_ALGO_CROWDSEC)
        return -EINVAL;
    if (job->challenge_len > ANUBIS_CH_BYTES)
        return -EINVAL;
    if (job->algo == ANUBIS_ALGO_CROWDSEC && job->challenge_len > 44)
        return -EINVAL;

    writel(job->challenge_len, bar + ANUBIS_REG_CH_LEN);
    writel(0, bar + ANUBIS_REG_CH_INDEX);
    for (i = 0; i < DIV_ROUND_UP(job->challenge_len, 4); i++) {
        u32 w = 0;
        size_t n = min_t(size_t, 4, job->challenge_len - 4 * i);
        memcpy(&w, job->challenge + 4 * i, n);
        writel(w, bar + ANUBIS_REG_CH_DATA);
    }
    writel(lower_32_bits(job->nonce), bar + ANUBIS_REG_NONCE_LO);
    writel(upper_32_bits(job->nonce), bar + ANUBIS_REG_NONCE_HI);
    writel(job->difficulty, bar + ANUBIS_REG_DIFF);
    if (job->algo == ANUBIS_ALGO_CROWDSEC)
        writel(job->max_tries, bar + ANUBIS_REG_HX_TRIES);
    writel((u32)job->algo << ANUBIS_CTRL_ALGO_SHIFT | ANUBIS_CTRL_START,
           bar + ANUBIS_REG_CTRL);

    for (t = 0; t < WAIT_MS; t++) {
        status = readl(bar + ANUBIS_REG_STATUS);
        if (status & ANUBIS_STATUS_DONE)
            break;
        msleep(1);
    }
    if (!(status & ANUBIS_STATUS_DONE))
        return -ETIMEDOUT;

    memset(res, 0, sizeof(*res));
    res->status = status;
    res->hashes = readl(bar + ANUBIS_REG_HASHES);
    res->hit_nonce = ((u64)readl(bar + ANUBIS_REG_HIT_NONCE_HI) << 32) |
                     readl(bar + ANUBIS_REG_HIT_NONCE_LO);
    for (i = 0; i < 8; i++) {
        v = readl(bar + ANUBIS_REG_RESULT(i));
        res->tag[4*i + 0] = v & 0xff;
        res->tag[4*i + 1] = (v >> 8) & 0xff;
        res->tag[4*i + 2] = (v >> 16) & 0xff;
        res->tag[4*i + 3] = (v >> 24) & 0xff;
    }
    return 0;
}

static int anubis_load_program(struct anubis_card *card,
                               const struct anubis_program *prog)
{
    void __iomem *bar = card->bar;
    int i;

    if (prog->ninstr < 1 || prog->ninstr > 512)
        return -EINVAL;
    if (prog->tries < 1 || prog->tries > 1000000)
        return -EINVAL;

    writel(0, bar + ANUBIS_REG_PGM_ADDR);
    for (i = 0; i < ANUBIS_PGM_DWORDS; i++)
        writel(prog->words[i], bar + ANUBIS_REG_PGM_DATA);
    writel(prog->ninstr, bar + ANUBIS_REG_PGM_NINSTR);
    for (i = 0; i < 8; i++)
        writel((u32)(prog->keys[i / 2] >> (32 * (i & 1))),
               bar + ANUBIS_REG_KEY(i));
    writel(prog->tries, bar + ANUBIS_REG_HX_TRIES);
    return 0;
}

/* ---- character device --------------------------------------------------- */
static int anubis_open(struct inode *inode, struct file *file)
{
    file->private_data = anubis_card;
    return 0;
}

static int anubis_release(struct inode *inode, struct file *file)
{
    return 0;
}

static long anubis_ioctl(struct file *file, unsigned int cmd,
                         unsigned long arg)
{
    struct anubis_card *card = file->private_data;
    void __user *uarg = (void __user *)arg;
    struct anubis_job job;
    struct anubis_result res;
    struct anubis_program *prog;
    struct anubis_reg reg;
    u32 id;
    int rc = 0;

    if (!card)
        return -ENODEV;

    switch (cmd) {
    case ANUBIS_IOC_GET_ID:
        id = readl(card->bar + ANUBIS_REG_ID);
        if (copy_to_user(uarg, &id, sizeof(id)))
            return -EFAULT;
        return 0;

    case ANUBIS_IOC_REG_READ:
        if (copy_from_user(&reg, uarg, sizeof(reg)))
            return -EFAULT;
        if ((reg.offset & 3) || reg.offset >= ANUBIS_BAR_SIZE)
            return -EINVAL;
        reg.value = readl(card->bar + reg.offset);
        if (copy_to_user(uarg, &reg, sizeof(reg)))
            return -EFAULT;
        return 0;

    case ANUBIS_IOC_REG_WRITE:
        if (copy_from_user(&reg, uarg, sizeof(reg)))
            return -EFAULT;
        if ((reg.offset & 3) || reg.offset >= ANUBIS_BAR_SIZE)
            return -EINVAL;
        writel(reg.value, card->bar + reg.offset);
        return 0;

    case ANUBIS_IOC_RUN:
        if (copy_from_user(&job, uarg, sizeof(job)))
            return -EFAULT;
        if (mutex_lock_interruptible(&card->lock))
            return -ERESTARTSYS;
        rc = anubis_hw_run(card, &job, &res);
        mutex_unlock(&card->lock);
        if (rc)
            return rc;
        if (copy_to_user(uarg, &res, sizeof(res)))
            return -EFAULT;
        return 0;

    case ANUBIS_IOC_LOAD_PROGRAM:
        prog = memdup_user(uarg, sizeof(*prog));
        if (IS_ERR(prog))
            return PTR_ERR(prog);
        if (mutex_lock_interruptible(&card->lock)) {
            kfree(prog);
            return -ERESTARTSYS;
        }
        rc = anubis_load_program(card, prog);
        mutex_unlock(&card->lock);
        kfree(prog);
        return rc;

    default:
        return -ENOTTY;
    }
}

static const struct file_operations anubis_fops = {
    .owner          = THIS_MODULE,
    .open           = anubis_open,
    .release        = anubis_release,
    .unlocked_ioctl = anubis_ioctl,
    .compat_ioctl   = anubis_ioctl,
};

/* ---- PCI probe ---------------------------------------------------------- */
static int anubis_probe(struct pci_dev *pdev, const struct pci_device_id *id)
{
    struct anubis_card *card;
    int rc;

    rc = pcim_enable_device(pdev);
    if (rc)
        return rc;
    rc = pcim_iomap_regions(pdev, BIT(0), DRV_NAME);
    if (rc)
        return rc;

    card = devm_kzalloc(&pdev->dev, sizeof(*card), GFP_KERNEL);
    if (!card)
        return -ENOMEM;
    card->pdev = pdev;
    card->bar = pcim_iomap_table(pdev)[0];
    dev_info(&pdev->dev, "anubis: BAR0 start=%llx len=%llx flags=%llx iomap=%px\n",
             (unsigned long long)pci_resource_start(pdev, 0),
             (unsigned long long)pci_resource_len(pdev, 0),
             (unsigned long long)pci_resource_flags(pdev, 0),
             card->bar);
    if (!card->bar)
        return -ENOMEM;
    mutex_init(&card->lock);
    pci_set_drvdata(pdev, card);

    dev_info(&pdev->dev, "anubis: card at %s\n", pci_name(pdev));
    rc = anubis_self_test(pdev, card->bar, "hello anubis",
                          0x0123456789ABCDEFULL);
    dev_info(&pdev->dev, "anubis: self-test %s\n", rc ? "FAILED" : "finished");

    rc = alloc_chrdev_region(&card->devt, 0, 1, DRV_NAME);
    if (rc)
        return rc;
    cdev_init(&card->cdev, &anubis_fops);
    card->cdev.owner = THIS_MODULE;
    rc = cdev_add(&card->cdev, card->devt, 1);
    if (rc)
        goto err_region;

    card->class = class_create(DRV_NAME);
    if (IS_ERR(card->class)) {
        rc = PTR_ERR(card->class);
        goto err_cdev;
    }
    if (IS_ERR(device_create(card->class, NULL, card->devt, card,
                             DRV_NAME))) {
        rc = -ENODEV;
        goto err_class;
    }

    anubis_card = card;
    dev_info(&pdev->dev, "anubis: /dev/%s ready\n", DRV_NAME);
    return 0;

err_class:
    class_destroy(card->class);
err_cdev:
    cdev_del(&card->cdev);
err_region:
    unregister_chrdev_region(card->devt, 1);
    return rc;
}

static void anubis_remove(struct pci_dev *pdev)
{
    struct anubis_card *card = pci_get_drvdata(pdev);

    if (!card)
        return;
    device_destroy(card->class, card->devt);
    class_destroy(card->class);
    cdev_del(&card->cdev);
    unregister_chrdev_region(card->devt, 1);
    anubis_card = NULL;
    dev_info(&pdev->dev, "anubis: removed\n");
}

static const struct pci_device_id anubis_ids[] = {
    { PCI_DEVICE(ANUBIS_VENDOR_ID, ANUBIS_DEVICE_ID) },
    { 0, }
};
MODULE_DEVICE_TABLE(pci, anubis_ids);

static struct pci_driver anubis_driver = {
    .name     = DRV_NAME,
    .id_table = anubis_ids,
    .probe    = anubis_probe,
    .remove   = anubis_remove,
};
module_pci_driver(anubis_driver);

MODULE_LICENSE("Dual MIT/GPL");
MODULE_DESCRIPTION("Anubis proof-of-work card driver (PBX0 + HashX loader)");
