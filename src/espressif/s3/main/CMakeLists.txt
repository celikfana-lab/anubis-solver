idf_component_register(
    SRCS
        "main.c"
        "anubis_core.c"
        "sha256_soft.c"
        "sha_hw.c"
        "solver.c"
        "uart_io.c"
    INCLUDE_DIRS "."
    PRIV_REQUIRES
        esp_driver_uart
        esp_driver_usb_serial_jtag
        esp_timer
        esp_rom
        log
)
