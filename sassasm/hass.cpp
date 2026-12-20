// hassasm - SM75 (Turing) HASS assembler
//
// Reads HASS (human-readable SASS) and writes a CUDA ELF cubin.  The
// instruction encoder, label resolver, control-code encoder and ELF writer
// are all implemented in this file; no assembler or ptxas runs at runtime.

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <map>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

using i128 = __int128_t;
using u128 = __uint128_t;

struct HassCoeff { uint64_t w[3]; };
struct HassMod { const char *name; HassCoeff q; };
struct HassKey {
    const char *name;
    const HassMod *mods;
    uint16_t nmods;
    uint16_t nvals;
    uint8_t t;
    const HassCoeff *vals;
    const int64_t *check;
    uint8_t nrows;
};

#include "hass_tables.inc"

static std::string trim(const std::string &s) {
    size_t a = 0, b = s.size();
    while (a < b && std::isspace((unsigned char)s[a])) a++;
    while (b > a && std::isspace((unsigned char)s[b - 1])) b--;
    return s.substr(a, b - a);
}

static std::string lower_copy(std::string s) {
    for (char &c : s) c = (char)std::tolower((unsigned char)c);
    return s;
}

/* ---------------- encoding ---------------- */

struct U192 { uint64_t w[3] = {0,0,0}; };

static inline void mask_mod(U192 &a, unsigned t) {
    uint64_t m = t ? ((1ULL << t) - 1ULL) : 0ULL;
    a.w[2] &= m;
}

static void mul_add_mod(U192 &a, const HassCoeff &q, bool neg, uint64_t mag, unsigned t) {
    if (mag == 0) return;
    u128 t0 = (u128)q.w[0] * (u128)mag;
    u128 t1 = (u128)q.w[1] * (u128)mag + (uint64_t)(t0 >> 64);
    u128 t2 = (u128)q.w[2] * (u128)mag + (uint64_t)(t1 >> 64);
    uint64_t p0 = (uint64_t)t0;
    uint64_t p1 = (uint64_t)t1;
    uint64_t p2 = (uint64_t)t2;
    if (!neg) {
        u128 s0 = (u128)a.w[0] + p0;
        a.w[0] = (uint64_t)s0;
        u128 s1 = (u128)a.w[1] + p1 + (uint64_t)(s0 >> 64);
        a.w[1] = (uint64_t)s1;
        u128 s2 = (u128)a.w[2] + p2 + (uint64_t)(s1 >> 64);
        a.w[2] = (uint64_t)s2;
    } else {
        u128 s0 = (u128)a.w[0] - p0;
        a.w[0] = (uint64_t)s0;
        uint64_t borrow = (uint64_t)(s0 >> 64) ? 1ULL : 0ULL;
        u128 s1 = (u128)a.w[1] - p1 - borrow;
        a.w[1] = (uint64_t)s1;
        borrow = (uint64_t)(s1 >> 64) ? 1ULL : 0ULL;
        u128 s2 = (u128)a.w[2] - p2 - borrow;
        a.w[2] = (uint64_t)s2;
    }
    mask_mod(a, t);
}

static int find_mod_index(const HassKey &k, const std::string &name) {
    for (unsigned i = 0; i < k.nmods; i++) {
        if (name == k.mods[i].name) return (int)i;
    }
    return -1;
}

static const HassKey *find_key(const std::string &key) {
    size_t lo = 0, hi = hass_keys_count;
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        int c = std::strcmp(key.c_str(), hass_keys[mid].name);
        if (c == 0) return &hass_keys[mid];
        if (c < 0) hi = mid; else lo = mid + 1;
    }
    return nullptr;
}

static std::string list_key_candidates(const std::string &base) {
    std::string out;
    for (size_t i = 0; i < hass_keys_count; i++) {
        const char *n = hass_keys[i].name;
        if (std::strncmp(n, base.c_str(), base.size()) == 0 &&
            (n[base.size()] == '_' || n[base.size()] == '\0')) {
            if (!out.empty()) out += ", ";
            out += n;
        }
    }
    return out;
}

static uint64_t parse_ctrl(const std::string &s) {
    // [B------:R-:W-:Y:S11]
    std::string x = trim(s);
    if (x.size() >= 2 && x.front() == '[' && x.back() == ']')
        x = x.substr(1, x.size() - 2);
    if (x.empty() || x[0] != 'B')
        throw std::runtime_error("invalid control code '" + s + "'");
    std::vector<std::string> parts;
    size_t start = 0;
    while (true) {
        size_t pos = x.find(':', start);
        if (pos == std::string::npos) { parts.push_back(x.substr(start)); break; }
        parts.push_back(x.substr(start, pos - start));
        start = pos + 1;
    }
    if (parts.size() != 5 || parts[0].size() != 7 ||
        parts[1].size() != 2 || parts[2].size() != 2 ||
        parts[3].size() != 1 || parts[4].size() != 3)
        throw std::runtime_error("invalid control code '" + s + "'");
    uint64_t wait = 0, rd = 7, wr = 7, yld = 1, stall = 0;
    for (unsigned i = 0; i < 6; i++) {
        char c = parts[0][1 + i];
        if (c == '-') continue;
        if (c < '0' || c > '5')
            throw std::runtime_error("bad wait-barrier in control code '" + s + "'");
        wait |= 1ULL << (unsigned)(c - '0');
    }
    if (parts[1][0] != 'R' || parts[2][0] != 'W')
        throw std::runtime_error("bad control code '" + s + "'");
    if (parts[1][1] != '-') {
        if (parts[1][1] < '0' || parts[1][1] > '5')
            throw std::runtime_error("bad read-barrier in control code '" + s + "'");
        rd = (uint64_t)(parts[1][1] - '0');
    }
    if (parts[2][1] != '-') {
        if (parts[2][1] < '0' || parts[2][1] > '5')
            throw std::runtime_error("bad write-barrier in control code '" + s + "'");
        wr = (uint64_t)(parts[2][1] - '0');
    }
    if (parts[3][0] == 'Y') yld = 0;
    else if (parts[3][0] == '-') yld = 1;
    else throw std::runtime_error("bad yield in control code '" + s + "'");
    if (parts[4][0] != 'S' || !std::isdigit((unsigned char)parts[4][1]) ||
        !std::isdigit((unsigned char)parts[4][2]))
        throw std::runtime_error("bad stall in control code '" + s + "'");
    stall = (uint64_t)(parts[4][1] - '0') * 10 + (uint64_t)(parts[4][2] - '0');
    if (stall > 15) throw std::runtime_error("stall > 15 in control code '" + s + "'");
    {
        // Bits 105..109 encode usched_info; Turing's opex tables define
        // values 0..27 only (28..31 are invalid encodings).
        uint64_t usched = stall | (yld << 4);
        if (usched > 27)
            throw std::runtime_error("invalid control code '" + s +
                "': stall>11 with '-' yield encodes usched_info 28..31; use 'Y' yield for stalls 12..15");
    }
    return (wait << 11) | (rd << 8) | (wr << 5) | (yld << 4) | stall;
}

static void encode_insn(const HassKey &k, const std::vector<i128> &vals,
                        const std::vector<std::string> &mods, uint64_t ctrl,
                        uint64_t out[2]) {
    if (vals.size() != k.nvals)
        throw std::runtime_error("internal: value count mismatch for " + std::string(k.name));
    std::vector<int> mod_idx;
    std::vector<uint8_t> present(k.nmods, 0);
    for (const std::string &m : mods) {
        int idx = find_mod_index(k, m);
        if (idx < 0)
            throw std::runtime_error("unsupported modifier '" + m + "' for " + k.name);
        mod_idx.push_back(idx);
        present[(size_t)idx] = 1;
    }
    if (k.nrows) {
        size_t cols = (size_t)k.nmods + (size_t)k.nvals;
        for (unsigned r = 0; r < k.nrows; r++) {
            const int64_t *row = k.check + (size_t)r * cols;
            i128 dot = 0;
            for (unsigned j = 0; j < k.nmods; j++)
                if (present[j]) dot += (i128)row[j];
            for (unsigned j = 0; j < k.nvals; j++)
                dot += (i128)row[k.nmods + j] * vals[j];
            if (dot != 0)
                throw std::runtime_error("unsupported modifier/value combination for " +
                    std::string(k.name) +
                    " (not a determined SM75 encoding; this operand/modifier pattern was not observed in the SM75 corpus)");
        }
    }
    U192 acc;
    for (int idx : mod_idx)
        mul_add_mod(acc, k.mods[idx].q, false, 1, k.t);
    for (size_t i = 0; i < vals.size(); i++) {
        i128 v = vals[i];
        bool neg = v < 0;
        u128 mag = neg ? (u128)(-v) : (u128)v;
        if (mag > (u128)0xffffffffffffffffULL)
            throw std::runtime_error("operand value too large for encoding");
        mul_add_mod(acc, k.vals[i], neg, (uint64_t)mag, k.t);
    }
    uint64_t lo, hi;
    if (k.t == 0) {
        lo = acc.w[0];
        hi = acc.w[1];
    } else {
        unsigned t = k.t;
        lo = (acc.w[0] >> t) | (acc.w[1] << (64 - t));
        hi = (acc.w[1] >> t) | (acc.w[2] << (64 - t));
    }
    uint64_t mask = ((1ULL << 17) - 1ULL) << 41;
    hi = (hi & ~mask) | ((ctrl & 0x1ffffULL) << 41);
    out[0] = lo;
    out[1] = hi;
}

/* ---------------- parser ---------------- */

static int mod_pre_char(char c) {
    switch (c) {
        case '!': return 1; // cNOT
        case '-': return 2; // cNEG
        case '|': return 3; // cABS
        case '~': return 4; // cINV
        default: return 0;
    }
}
static const char *pre_mod_name(int k) {
    switch (k) {
        case 1: return "cNOT";
        case 2: return "cNEG";
        case 3: return "cABS";
        case 4: return "cINV";
        default: return "";
    }
}

struct ModSplit {
    std::string main;
    std::vector<std::string> mods;
};

/* Trailing .NAME modifiers: each segment is '.' followed by one or more
 * word characters (or, for immediate values, must start with a letter). */
static bool trailing_mod_split(const std::string &s, size_t start,
                               bool post_alpha, std::string &main,
                               std::vector<std::string> &mods, bool &had_post) {
    had_post = false;
    // Find the earliest dot whose entire suffix is a sequence of .word runs.
    for (size_t i = start; i < s.size(); i++) {
        if (s[i] != '.') continue;
        size_t j = i;
        bool ok = true;
        while (j < s.size()) {
            if (s[j] != '.') { ok = false; break; }
            j++;
            size_t a = j;
            if (j >= s.size()) { ok = false; break; }
            if (post_alpha) {
                if (!(std::isalpha((unsigned char)s[j]) || s[j] == '_')) { ok = false; break; }
            } else {
                if (!(std::isalnum((unsigned char)s[j]) || s[j] == '_')) { ok = false; break; }
            }
            while (j < s.size() && (std::isalnum((unsigned char)s[j]) || s[j] == '_')) j++;
            (void)a;
        }
        if (ok) {
            main = s.substr(start, i - start);
            std::string suf = s.substr(i);
            size_t p = 0;
            while (p < suf.size()) {
                size_t q = suf.find('.', p + 1);
                std::string seg = q == std::string::npos ? suf.substr(p + 1)
                                                         : suf.substr(p + 1, q - p - 1);
                mods.push_back(seg);
                p = q == std::string::npos ? suf.size() : q;
            }
            had_post = true;
            return true;
        }
    }
    main = s.substr(start);
    return false;
}

static ModSplit split_modifiers(const std::string &s) {
    ModSplit r;
    size_t pos = 0;
    while (pos < s.size() && mod_pre_char(s[pos])) {
        r.mods.push_back(pre_mod_name(mod_pre_char(s[pos])));
        pos++;
    }
    // Strip optional trailing '|' (absolute-value syntax).
    std::string rest = s.substr(pos);
    if (!rest.empty() && rest.back() == '|') rest.pop_back();
    bool had = false;
    trailing_mod_split(rest, 0, false, r.main, r.mods, had);
    if (!had) r.main = rest;
    if (!r.main.empty() && r.main.back() == '|') r.main.pop_back();
    return r;
}

static bool split_immediate_modifiers(const std::string &s, std::string &value,
                                      std::vector<std::string> &mods) {
    bool had = false;
    if (!trailing_mod_split(s, 0, true, value, mods, had)) {
        value = s;
        return false;
    }
    return true;
}

static bool parse_number(const std::string &txt, i128 &out, bool &is_neg, bool allow_decimal) {
    std::string s = trim(txt);
    if (s.empty()) return false;
    size_t pos = 0;
    bool neg = false;
    if (s[pos] == '+' || s[pos] == '-') { neg = s[pos] == '-'; pos++; }
    if (pos >= s.size()) return false;
    bool hex = false;
    if (pos + 1 < s.size() && s[pos] == '0' && (s[pos+1] == 'x' || s[pos+1] == 'X')) {
        hex = true; pos += 2;
    } else if (!allow_decimal) {
        return false;
    }
    if (pos >= s.size()) return false;
    u128 v = 0;
    bool any = false;
    for (; pos < s.size(); pos++) {
        int d;
        char c = s[pos];
        if (c >= '0' && c <= '9') d = c - '0';
        else if (hex && c >= 'a' && c <= 'f') d = c - 'a' + 10;
        else if (hex && c >= 'A' && c <= 'F') d = c - 'A' + 10;
        else return false;
        any = true;
        v = v * (hex ? 16 : 10) + (unsigned)d;
        if (v > (u128)0xffffffffffffffffULL) return false;
    }
    if (!any) return false;
    out = neg ? -(i128)v : (i128)v;
    is_neg = neg;
    return true;
}

static uint16_t double_to_half(double dv) {
    float f = (float)dv;
    uint32_t x;
    std::memcpy(&x, &f, sizeof(x));
    uint32_t sign = (x >> 16) & 0x8000u;
    int32_t exp = (int32_t)((x >> 23) & 0xffu) - 127 + 15;
    uint32_t mant = x & 0x7fffffu;
    if (exp <= 0) {
        if (exp < -10) return (uint16_t)sign;
        mant |= 0x800000u;
        uint32_t shift = (uint32_t)(14 - exp);
        uint32_t rem = mant & ((1u << shift) - 1u);
        uint32_t half = mant >> shift;
        uint32_t halfway = 1u << (shift - 1);
        if (rem > halfway || (rem == halfway && (half & 1u))) half++;
        return (uint16_t)(sign | half);
    } else if (exp >= 31) {
        if (((x >> 23) & 0xffu) == 0xffu && mant != 0)
            return (uint16_t)(sign | 0x7e00u);
        return (uint16_t)(sign | 0x7c00u);
    }
    uint32_t half = ((uint32_t)exp << 10) | (mant >> 13);
    uint32_t rem = mant & 0x1fffu;
    if (rem > 0x1000u || (rem == 0x1000u && (half & 1u))) {
        half++;
        if (half == 0x7c00u) return (uint16_t)(sign | 0x7c00u);
    }
    return (uint16_t)(sign | half);
}

static bool parse_float_value(const std::string &value, const std::string &op,
                              const std::string &opfull, i128 &out) {
    std::string s = lower_copy(trim(value));
    if (s.empty()) return false;
    if (s.size() > 2 && s[0] == '0' && s[1] == 'f') {
        u128 v = 0;
        for (size_t i = 2; i < s.size(); i++) {
            char c = s[i]; int d;
            if (c >= '0' && c <= '9') d = c - '0';
            else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
            else return false;
            v = (v << 4) | (unsigned)d;
            if (v > (u128)0xffffffffffffffffULL) return false;
        }
        out = (i128)v;
        return true;
    }
    char prec = 0;
    if (!op.empty() && (op[0] == 'H' || op[0] == 'F' || op[0] == 'D'))
        prec = op[0];
    else if (op == "MUFU" || op == "RRO") {
        if (opfull.find("64") != std::string::npos) prec = 'D';
        else if (opfull.find("16") != std::string::npos) prec = 'H';
        else prec = 'F';
    }
    if (prec == 0) return false;
    // Python accepts +/-QNAN as a unique NaN.
    size_t p = 0;
    if (p < s.size() && (s[p] == '+' || s[p] == '-')) p++;
    if (s.compare(p, std::string::npos, "qnan") == 0)
        s = s.substr(0, p) + "nan";
    char *end = nullptr;
    errno = 0;
    double dv = std::strtod(s.c_str(), &end);
    if (end == s.c_str() || *end != '\0') return false;
    uint64_t bits = 0;
    if (prec == 'D') {
        std::memcpy(&bits, &dv, sizeof(bits));
        bits >>= 32;
    } else if (prec == 'F') {
        float fv = (float)dv;
        uint32_t b;
        std::memcpy(&b, &fv, sizeof(b));
        bits = b;
    } else {
        bits = double_to_half(dv);
    }
    out = (i128)bits;
    return true;
}

static const char *index_prefixes[] = {"SBSET", "UR", "UP", "SB", "SR", "R", "P", "B"};

static bool parse_indexed_main(const std::string &in, std::string &type, i128 &val) {
    std::string s = in;
    if (s == "RZ") s = "R255";
    else if (s == "URZ") s = "UR63";
    else if (s == "PT") s = "P7";
    else if (s == "UPT") s = "UP7";
    for (const char *pre : index_prefixes) {
        size_t n = std::strlen(pre);
        if (s.compare(0, n, pre) != 0) continue;
        if (s.size() == n) continue;
        size_t i = n;
        uint64_t v = 0;
        bool any = false;
        while (i < s.size() && std::isdigit((unsigned char)s[i])) {
            any = true;
            v = v * 10 + (uint64_t)(s[i] - '0');
            if (v > 1000000) return false;
            i++;
        }
        if (!any || i != s.size()) continue;
        type = pre;
        val = (i128)v;
        return true;
    }
    return false;
}

static void parse_address(const std::string &in, std::string &type,
                          std::vector<i128> &vals, std::vector<std::string> &mods) {
    std::string s = trim(in);
    if (s.size() >= 2 && s.front() == '[' && s.back() == ']')
        s = s.substr(1, s.size() - 2);
    // Split on '+', and also insert a split before a '-' that starts a hex
    // immediate (e.g. R0-0x8 becomes R0 and -0x8).
    std::vector<std::string> parts;
    std::string cur;
    for (size_t i = 0; i < s.size(); i++) {
        char c = s[i];
        if (c == '+') {
            parts.push_back(trim(cur)); cur.clear(); continue;
        }
        if (c == '-' && i + 1 < s.size() && s[i+1] == '0' && i + 2 < s.size() &&
            (s[i+2] == 'x' || s[i+2] == 'X') && !cur.empty()) {
            parts.push_back(trim(cur)); cur.clear();
        }
        cur.push_back(c);
    }
    parts.push_back(trim(cur));

    bool have_r = false, have_ur = false, have_i = false;
    i128 rv = 0, urv = 0, iv = 0;
    std::vector<std::string> rmods, urmods, imods;
    for (std::string p : parts) {
        p = trim(p);
        if (p.empty()) continue;
        // Integer immediate if it contains 0x or looks numeric.
        bool maybe_int = (p.find("0x") != std::string::npos || p.find("0X") != std::string::npos ||
                          std::isdigit((unsigned char)p[0]) ||
                          ((p[0] == '-' || p[0] == '+') && p.size() > 1 &&
                           std::isdigit((unsigned char)p[1])));
        if (maybe_int) {
            i128 v; bool neg;
            if (!parse_number(p, v, neg, true))
                throw std::runtime_error("bad address immediate '" + p + "'");
            iv = v; have_i = true;
            if (neg) imods.push_back("NegIntImme");
            continue;
        }
        ModSplit ms = split_modifiers(p);
        std::string off_type; i128 off_val;
        if (!parse_indexed_main(ms.main, off_type, off_val))
            throw std::runtime_error("bad address part '" + p + "'");
        std::vector<std::string> tm;
        for (auto &m : ms.mods) tm.push_back(off_type + "." + m);
        if (off_type == "R") {
            have_r = true; rv = off_val; rmods = tm;
        } else if (off_type == "UR") {
            have_ur = true; urv = off_val; urmods = tm;
        } else {
            throw std::runtime_error("bad address register type '" + off_type + "'");
        }
    }
    type = "A";
    vals.clear(); mods.clear();
    if (have_r) { type += "R"; vals.push_back(rv); }
    if (have_ur) { type += "UR"; vals.push_back(urv); }
    type += "I";
    vals.push_back(have_i ? iv : (i128)0);
    for (auto &m : rmods) mods.push_back(m);
    for (auto &m : urmods) mods.push_back(m);
    for (auto &m : imods) mods.push_back(m);
}

static void parse_const_memory(const std::string &s, std::string &type,
                               std::vector<i128> &vals, std::vector<std::string> &mods) {
    if (s.size() < 5 || s[0] != 'c' || s[1] != '[')
        throw std::runtime_error("bad constant memory operand '" + s + "'");
    size_t p = s.find(']');
    if (p == std::string::npos) throw std::runtime_error("bad constant memory operand '" + s + "'");
    std::string bank_s = trim(s.substr(2, p - 2));
    size_t q = s.find('[', p + 1);
    if (q == std::string::npos) throw std::runtime_error("bad constant memory operand '" + s + "'");
    size_t r = s.rfind(']');
    if (r == std::string::npos || r <= q) throw std::runtime_error("bad constant memory operand '" + s + "'");
    std::string addr_s = s.substr(q + 1, r - q - 1);
    i128 bank; bool neg;
    if (!parse_number(bank_s, bank, neg, true) || neg)
        throw std::runtime_error("bad constant bank '" + bank_s + "'");
    std::string atype; std::vector<i128> avals; std::vector<std::string> amods;
    parse_address(addr_s, atype, avals, amods);
    type = "c" + atype;
    vals.clear(); vals.push_back(bank);
    for (auto &v : avals) vals.push_back(v);
    mods = amods;
}

static void parse_ur_const_memory(const std::string &s, std::string &type,
                                  std::vector<i128> &vals, std::vector<std::string> &mods) {
    if (s.size() < 6 || s.compare(0, 3, "cx[") != 0)
        throw std::runtime_error("bad UR constant operand '" + s + "'");
    size_t p = s.find(']');
    if (p == std::string::npos) throw std::runtime_error("bad UR constant operand '" + s + "'");
    std::string bank_s = trim(s.substr(3, p - 3));
    size_t q = s.find('[', p + 1);
    size_t r = s.rfind(']');
    if (q == std::string::npos || r == std::string::npos || r <= q)
        throw std::runtime_error("bad UR constant operand '" + s + "'");
    std::string addr_s = s.substr(q + 1, r - q - 1);
    ModSplit ms = split_modifiers(bank_s);
    std::string bt; i128 bv;
    if (!parse_indexed_main(ms.main, bt, bv) || bt != "UR")
        throw std::runtime_error("bad UR constant bank '" + bank_s + "'");
    std::string atype; std::vector<i128> avals; std::vector<std::string> amods;
    parse_address(addr_s, atype, avals, amods);
    type = "cx" + atype;
    vals.clear(); vals.push_back(bv);
    for (auto &v : avals) vals.push_back(v);
    mods.clear();
    for (auto &m : ms.mods) mods.push_back("UR_" + m);
    for (auto &m : amods) mods.push_back(m);
}

static void parse_desc_address(const std::string &s, std::string &type,
                               std::vector<i128> &vals, std::vector<std::string> &mods) {
    // desc[URx][addr]
    if (s.size() < 8 || s.compare(0, 5, "desc[") != 0)
        throw std::runtime_error("bad desc operand '" + s + "'");
    size_t p = s.find(']');
    if (p == std::string::npos) throw std::runtime_error("bad desc operand '" + s + "'");
    std::string ur_s = trim(s.substr(5, p - 5));
    size_t q = s.find('[', p + 1);
    size_t r = s.rfind(']');
    if (q == std::string::npos || r == std::string::npos || r <= q)
        throw std::runtime_error("bad desc operand '" + s + "'");
    std::string addr_s = s.substr(q + 1, r - q - 1);
    ModSplit ms = split_modifiers(ur_s);
    std::string ut; i128 uv;
    if (!parse_indexed_main(ms.main, ut, uv) || ut != "UR")
        throw std::runtime_error("bad desc UR index '" + ur_s + "'");
    std::string atype; std::vector<i128> avals; std::vector<std::string> amods;
    parse_address(addr_s, atype, avals, amods);
    type = "d" + atype;
    vals.clear(); vals.push_back(uv);
    for (auto &v : avals) vals.push_back(v);
    mods = amods;
}

struct Operand {
    std::string type;
    std::vector<i128> vals;
    std::vector<std::string> mods;
    std::vector<std::string> tags;
};

static bool is_plain_decimal_integer(const std::string &s) {
    size_t i = 0;
    if (i < s.size() && (s[i] == '+' || s[i] == '-')) i++;
    if (i >= s.size()) return false;
    for (; i < s.size(); i++) if (!std::isdigit((unsigned char)s[i])) return false;
    return true;
}

static Operand parse_operand(const std::string &raw_operand, bool decimal_int_first,
                             const std::string &ins_op, const std::string &ins_opfull) {
    std::string operand = trim(raw_operand);
    Operand out;
    std::string value_s;
    std::vector<std::string> imm_mods;
    bool imm_has_mods = split_immediate_modifiers(operand, value_s, imm_mods);
    (void)imm_has_mods;

    // A leading sign or other pre-modifier is split off before classification,
    // matching CuAssembler's stripModifier().
    ModSplit outer = split_modifiers(operand);
    const std::string &op = outer.main;

    // indexed token (register/predicate/barrier)
    {
        std::string t; i128 v;
        if (parse_indexed_main(op, t, v)) {
            out.type = t; out.vals.push_back(v);
            out.mods = outer.mods;
            return out;
        }
    }
    if (!op.empty() && op[0] == '[') {
        parse_address(op, out.type, out.vals, out.mods);
        for (auto &m : outer.mods) out.mods.push_back(m);
        return out;
    }
    if (op.rfind("c[", 0) == 0) {
        parse_const_memory(op, out.type, out.vals, out.mods);
        for (auto &m : outer.mods) out.mods.push_back(m);
        return out;
    }
    // Integer immediate (hex, and optionally decimal in human mode).
    {
        std::string vs; std::vector<std::string> sm;
        split_immediate_modifiers(operand, vs, sm);
        bool plain_dec = is_plain_decimal_integer(trim(vs));
        bool starts_hex = false;
        {
            size_t p = 0;
            if (p < vs.size() && (vs[p] == '+' || vs[p] == '-')) p++;
            if (p + 1 < vs.size() && vs[p] == '0' && (vs[p+1] == 'x' || vs[p+1] == 'X'))
                starts_hex = true;
        }
        if (starts_hex || (plain_dec && decimal_int_first)) {
            i128 v; bool neg;
            if (parse_number(vs, v, neg, true)) {
                out.type = "II";
                out.vals.push_back(v);
                if (neg) out.mods.push_back("NegIntImme");
                for (auto &m : sm) out.mods.push_back(m);
                return out;
            }
        }
    }
    // Float immediate: 0f... or a decimal float literal.
    {
        std::string vs; std::vector<std::string> sm;
        split_immediate_modifiers(operand, vs, sm);
        i128 v;
        if (parse_float_value(vs, ins_op, ins_opfull, v)) {
            out.type = "FI";
            out.vals.push_back(v);
            for (auto &m : sm) out.mods.push_back(m);
            return out;
        }
    }
    if (op.rfind("desc", 0) == 0) {
        parse_desc_address(op, out.type, out.vals, out.mods);
        for (auto &m : outer.mods) out.mods.push_back(m);
        return out;
    }
    if (op.rfind("cx[", 0) == 0) {
        parse_ur_const_memory(op, out.type, out.vals, out.mods);
        for (auto &m : outer.mods) out.mods.push_back(m);
        return out;
    }
    // Label / special-register / symbolic operand.
    out.type = "L";
    out.mods.push_back(operand);
    return out;
}

struct ParsedInsn {
    std::string key;
    std::vector<i128> vals;
    std::vector<std::string> mods;
    std::string op;
    std::string opfull;
};

static std::string replace_scoreboard_sets(const std::string &s) {
    std::string out;
    for (size_t i = 0; i < s.size(); ) {
        if (s[i] == '{') {
            size_t j = i + 1;
            bool ok = true;
            std::vector<int> nums;
            while (j < s.size() && s[j] != '}') {
                while (j < s.size() && std::isspace((unsigned char)s[j])) j++;
                if (j >= s.size() || !std::isdigit((unsigned char)s[j])) { ok = false; break; }
                int v = 0;
                while (j < s.size() && std::isdigit((unsigned char)s[j])) {
                    v = v * 10 + (s[j] - '0'); j++;
                }
                nums.push_back(v);
                while (j < s.size() && std::isspace((unsigned char)s[j])) j++;
                if (j < s.size() && s[j] == ',') { j++; continue; }
                if (j < s.size() && s[j] == '}') break;
                ok = false; break;
            }
            if (ok && j < s.size() && s[j] == '}' && !nums.empty()) {
                unsigned mask = 0;
                for (int n : nums) { if (n >= 0 && n < 32) mask |= 1u << n; else ok = false; }
                if (ok) {
                    out += "SBSET" + std::to_string(mask);
                    i = j + 1;
                    continue;
                }
            }
        }
        out.push_back(s[i++]);
    }
    return out;
}

static const char *addr_funcs[] = {
    "BRA", "BRX", "BRXU", "CALL", "JMP", "JMX", "JMXU", "RET", "BSSY",
    "SSY", "CAL", "PRET", "PBK"
};
static bool is_addr_func(const std::string &op) {
    for (const char *x : addr_funcs) if (op == x) return true;
    return false;
}

static bool is_cvt_opcode(const std::string &op) {
    static const char *ops[] = {
        "I2F", "I2I", "F2I", "F2F", "I2FP", "I2IP", "F2IP", "F2FP", "FRND"
    };
    for (const char *x : ops) if (op == x) return true;
    return false;
}

static std::vector<std::string> posdep_modifiers(const std::string &op) {
    static const char *dtypes[] = {"S4","S8","S16","S32","S64","U4","U8","U16","U32","U64","F16","F32","F64"};
    static const char *rgba[] = {"R","G","B","A"};
    if (op == "I2I" || op == "F2F" || op == "IDP" || op == "HMMA" || op == "IMMA" ||
        op == "VADD" || op == "VMAD" || op == "VSHL" || op == "VSHR" ||
        op == "VSET" || op == "VSETP" || op == "VMNMX" || op == "VABSDIFF" ||
        op == "VABSDIFF4")
        return std::vector<std::string>(dtypes, dtypes + sizeof(dtypes)/sizeof(dtypes[0]));
    if (op == "TLD4")
        return std::vector<std::string>(rgba, rgba + 4);
    return {};
}

static std::string preprocess_branch_operands(const std::string &s) {
    // CuAssembler's p_RImmeAddr: R\d+\s*(-?0x[0-9a-fA-F]+)
    // It is not anchored, so it also matches the R# tail of UR#.
    std::string out;
    for (size_t i = 0; i < s.size(); ) {
        if (s[i] == 'R' && i + 1 < s.size() && std::isdigit((unsigned char)s[i+1])) {
            size_t j = i + 1;
            while (j < s.size() && std::isdigit((unsigned char)s[j])) j++;
            size_t k = j;
            while (k < s.size() && std::isspace((unsigned char)s[k])) k++;
            size_t m = k;
            if (m < s.size() && s[m] == '-') m++;
            if (m + 2 < s.size() && s[m] == '0' &&
                (s[m+1] == 'x' || s[m+1] == 'X')) {
                out += s.substr(i, j - i);
                out += ", ";
                i = k;
                continue;
            }
        }
        out.push_back(s[i++]);
    }
    return out;
}

static std::string normalize_instruction_text(const std::string &in) {
    // Collapse whitespace, then remove insignificant spaces exactly as
    // CuAssembler's __constTr does: a space survives only between two
    // "word or ?" characters.
    std::string collapsed;
    bool last_space = false;
    for (char c : in) {
        if (std::isspace((unsigned char)c)) {
            if (!last_space) collapsed.push_back(' ');
            last_space = true;
        } else {
            collapsed.push_back(c);
            last_space = false;
        }
    }
    auto is_word = [](char c) {
        return std::isalnum((unsigned char)c) || c == '_' || c == '?';
    };
    std::string out;
    for (size_t i = 0; i < collapsed.size(); i++) {
        char c = collapsed[i];
        if (c == ' ') {
            bool prev = i > 0 && is_word(collapsed[i - 1]);
            bool next = i + 1 < collapsed.size() && is_word(collapsed[i + 1]);
            if (prev && next) out.push_back(' ');
        } else {
            out.push_back(c);
        }
    }
    return trim(out);
}

static ParsedInsn parse_instruction(const std::string &text_in, uint64_t addr,
                                    bool decimal_int_first) {
    std::string text = trim(text_in);
    if (!text.empty() && text.back() == ';') { text.pop_back(); text = trim(text); }
    text = replace_scoreboard_sets(text);
    text = normalize_instruction_text(text);
    ParsedInsn r;
    // Optional leading predicate.
    i128 guard = 7;
    if (!text.empty() && text[0] == '@') {
        size_t p = 1;
        bool neg = false;
        if (p < text.size() && text[p] == '!') { neg = true; p++; }
        size_t sta = p;
        while (p < text.size() && (std::isalnum((unsigned char)text[p]) || text[p] == '_')) p++;
        std::string ptxt = text.substr(sta, p - sta);
        std::string type; i128 pv;
        if (!parse_indexed_main(ptxt, type, pv) || (type != "P" && type != "UP"))
            throw std::runtime_error("bad predicate '" + ptxt + "'");
        guard = pv + (neg ? 8 : 0);
        while (p < text.size() && std::isspace((unsigned char)text[p])) p++;
        text = text.substr(p);
    }
    // opcode token
    size_t p = 0;
    while (p < text.size()) {
        unsigned char c = (unsigned char)text[p];
        if (std::isalnum(c) || c == '_' || c == '.' || c == '?') p++;
        else break;
    }
    std::string opfull = text.substr(0, p);
    if (opfull.empty()) throw std::runtime_error("empty instruction");
    std::string operands = trim(text.substr(p));
    // split opcode tokens by '.'
    std::vector<std::string> op_tokens;
    {
        size_t st = 0;
        while (true) {
            size_t q = opfull.find('.', st);
            std::string tok = q == std::string::npos ? opfull.substr(st)
                                                     : opfull.substr(st, q - st);
            if (tok.empty()) throw std::runtime_error("bad opcode '" + opfull + "'");
            op_tokens.push_back(tok);
            if (q == std::string::npos) break;
            st = q + 1;
        }
    }
    r.op = op_tokens[0];
    r.opfull = opfull;
    if (is_addr_func(r.op)) operands = preprocess_branch_operands(operands);

    r.vals.push_back(guard);
    for (auto &tok : op_tokens) r.mods.push_back("0_" + tok);

    if (!operands.empty()) {
        std::vector<std::string> ops;
        std::string cur;
        int depth_sq = 0, depth_pa = 0, depth_br = 0;
        for (char c : operands) {
            if (c == '[') depth_sq++;
            else if (c == ']') depth_sq--;
            else if (c == '(') depth_pa++;
            else if (c == ')') depth_pa--;
            else if (c == '{') depth_br++;
            else if (c == '}') depth_br--;
            if (c == ',' && depth_sq == 0 && depth_pa == 0 && depth_br == 0) {
                ops.push_back(trim(cur)); cur.clear();
            } else cur.push_back(c);
        }
        ops.push_back(trim(cur));
        for (size_t i = 0; i < ops.size(); i++) {
            Operand opnd = parse_operand(ops[i], decimal_int_first, r.op, r.opfull);
            r.key += "_" + opnd.type;
            for (auto &v : opnd.vals) r.vals.push_back(v);
            for (auto &m : opnd.mods) r.mods.push_back(std::to_string(i + 1) + "_" + m);
        }
    }
    r.key = r.op + r.key;

    // Special treatments.
    if (r.op == "PLOP3" || r.op == "UPLOP3") {
        if (r.vals.size() >= 2) {
            i128 &v = r.vals[r.vals.size() - 2];
            v = (v & 7) + ((v & 0xf8) << 5);
        }
    }
    if (is_cvt_opcode(r.op)) {
        if (opfull.find("64") != std::string::npos) r.mods.push_back("0_CVT64");
    }
    if (is_addr_func(r.op)) {
        bool ends_ii = r.key.size() >= 3 && r.key.compare(r.key.size() - 3, 3, "_II") == 0;
        if (ends_ii && opfull.find("ABS") == std::string::npos) {
            i128 target = r.vals.back();
            i128 rel = target - (i128)addr - 16;
            if (rel < 0) r.mods.push_back("0_NegAddrOffset");
            r.vals.back() = rel;
        }
    }
    if (posdep_modifiers(r.op).size() > 0) {
        auto allowed = posdep_modifiers(r.op);
        int counter = 0;
        for (auto &m : r.mods) {
            if (m.size() > 2 && m[0] == '0' && m[1] == '_') {
                std::string suf = m.substr(2);
                if (std::find(allowed.begin(), allowed.end(), suf) != allowed.end()) {
                    m += "@" + std::to_string(counter);
                    counter++;
                }
            }
        }
    }
    return r;
}

struct SelftestVector {
    uint64_t addr;
    const char *asm_text;
    uint64_t lo, hi;
};
#include "hass_selftest.inc"

static int selftest_builtin() {
    long bad = 0;
    for (size_t i = 0; i < selftest_vector_count; i++) {
        const SelftestVector &v = selftest_vectors[i];
        try {
            ParsedInsn ins = parse_instruction(v.asm_text, v.addr, false);
            const HassKey *k = find_key(ins.key);
            if (!k) throw std::runtime_error("unknown key " + ins.key);
            uint64_t code[2];
            encode_insn(*k, ins.vals, ins.mods, 0, code);
            if (code[0] != v.lo || code[1] != v.hi) {
                bad++;
                if (bad <= 8)
                    std::fprintf(stderr, "selftest encoding mismatch: %s\n", v.asm_text);
            }
        } catch (const std::exception &e) {
            bad++;
            if (bad <= 8)
                std::fprintf(stderr, "selftest error: %s: %s\n", v.asm_text, e.what());
        }
    }
    try {
        if (parse_ctrl("[B0-----:R-:W-:Y:S06]") != 0xfe6ULL) {
            bad++;
            std::fprintf(stderr, "selftest control-code mismatch\n");
        }
        if (parse_ctrl("[B------:R-:W-:-:S11]") != 0x7fbULL) {
            bad++;
            std::fprintf(stderr, "selftest default-control mismatch\n");
        }
        bool threw = false;
        try { (void)parse_ctrl("[B------:R-:W-:-:S15]"); }
        catch (...) { threw = true; }
        if (!threw) {
            bad++;
            std::fprintf(stderr, "selftest accepted an invalid control code\n");
        }
    } catch (const std::exception &e) {
        bad++;
        std::fprintf(stderr, "selftest control error: %s\n", e.what());
    }
    if (bad) return 1;
    std::printf("selftest: %zu instruction vectors and control-code checks passed\n",
                selftest_vector_count);
    return 0;
}

/* ---------------- HASS source and cubin emission ---------------- */

struct AsmError : std::runtime_error {
    int line;
    AsmError(int l, const std::string &m) : std::runtime_error(m), line(l) {}
};

struct ByteBuf {
    std::vector<uint8_t> p;
    void put8(uint8_t v) { p.push_back(v); }
    void put16(uint16_t v) { put8((uint8_t)v); put8((uint8_t)(v >> 8)); }
    void put32(uint32_t v) {
        put8((uint8_t)v); put8((uint8_t)(v >> 8));
        put8((uint8_t)(v >> 16)); put8((uint8_t)(v >> 24));
    }
    void put64(uint64_t v) { put32((uint32_t)v); put32((uint32_t)(v >> 32)); }
    void put(const void *data, size_t n) {
        const uint8_t *q = (const uint8_t *)data;
        p.insert(p.end(), q, q + n);
    }
    void put_str(const std::string &s) { p.insert(p.end(), s.begin(), s.end()); }
    void zero(size_t n) { p.resize(p.size() + n, 0); }
    void align(size_t a) {
        size_t rem = p.size() % a;
        if (rem) zero(a - rem);
    }
};

static void put_shdr(ByteBuf &b, uint32_t name, uint32_t type,
                     uint64_t flags, uint64_t off, uint64_t size,
                     uint32_t link, uint32_t info, uint64_t align,
                     uint64_t entsize) {
    b.put32(name);
    b.put32(type);
    b.put64(flags);
    b.put64(0); /* sh_addr */
    b.put64(off);
    b.put64(size);
    b.put32(link);
    b.put32(info);
    b.put64(align);
    b.put64(entsize);
}

static void put_phdr(ByteBuf &b, uint32_t type, uint32_t flags,
                     uint64_t off, uint64_t filesz, uint64_t memsz,
                     uint64_t align) {
    b.put32(type);
    b.put32(flags);
    b.put64(off);
    b.put64(0);
    b.put64(0);
    b.put64(filesz);
    b.put64(memsz);
    b.put64(align);
}

static void put_attr_sval(ByteBuf &b, uint8_t attr, const uint8_t *payload,
                          size_t n) {
    b.put8(0x04);
    b.put8(attr);
    b.put16((uint16_t)n);
    if (n) b.put(payload, n);
}

struct KernelConfig {
    std::string name;
    bool has_kernel = false;
    bool has_regs = false;
    unsigned regs = 0;
    std::vector<unsigned> params;
};

struct AsmStmt {
    std::string text;
    int line;
};

static std::string read_file(const std::string &path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) throw std::runtime_error("cannot open input file '" + path + "'");
    std::ostringstream ss;
    ss << f.rdbuf();
    return ss.str();
}

static std::string strip_comment(const std::string &line) {
    size_t p1 = line.find("//");
    size_t p2 = line.find('#');
    size_t p = std::min(p1, p2);
    return (p == std::string::npos) ? line : line.substr(0, p);
}

static bool valid_label_name(const std::string &s) {
    if (s.empty()) return false;
    for (char c : s) {
        if (!(std::isalnum((unsigned char)c) || c == '_' || c == '.' || c == '$' || c == '@'))
            return false;
    }
    return true;
}

static bool valid_kernel_name(const std::string &s) {
    if (s.empty()) return false;
    if (!(std::isalpha((unsigned char)s[0]) || s[0] == '_')) return false;
    for (char c : s) {
        if (!(std::isalnum((unsigned char)c) || c == '_' || c == '.' || c == '$' || c == '@'))
            return false;
    }
    return true;
}

static bool label_chars_ok(const std::string &s) {
    return valid_label_name(s);
}

static std::string resolve_labels(const std::string &text,
                                  const std::map<std::string, uint64_t> &labels) {
    std::string out;
    for (size_t i = 0; i < text.size(); ) {
        if (text[i] != '`') { out.push_back(text[i++]); continue; }
        size_t p = i + 1;
        bool paren = false;
        if (p < text.size() && text[p] == '(') { paren = true; p++; }
        size_t st = p;
        while (p < text.size()) {
            char c = text[p];
            if (paren && c == ')') break;
            if (!(std::isalnum((unsigned char)c) || c == '_' || c == '.' || c == '$' || c == '@'))
                break;
            p++;
        }
        std::string name = text.substr(st, p - st);
        if (name.empty() || (paren && (p >= text.size() || text[p] != ')')))
            throw std::runtime_error("malformed label reference");
        auto it = labels.find(name);
        if (it == labels.end())
            throw std::runtime_error("undefined label '" + name + "'");
        char tmp[32];
        std::snprintf(tmp, sizeof(tmp), "0x%llx", (unsigned long long)it->second);
        out += tmp;
        i = paren ? p + 1 : p;
    }
    return out;
}

static void scan_max_gpr(const std::string &text, unsigned &max_gpr, bool &any) {
    for (size_t i = 0; i < text.size(); i++) {
        if (text[i] != 'R') continue;
        if (i > 0 && (std::isalnum((unsigned char)text[i-1]) || text[i-1] == '_')) continue;
        if (i + 1 >= text.size() || !std::isdigit((unsigned char)text[i+1])) continue;
        size_t j = i + 1;
        unsigned v = 0;
        while (j < text.size() && std::isdigit((unsigned char)text[j])) {
            v = v * 10 + (unsigned)(text[j] - '0');
            if (v > 1000000) break;
            j++;
        }
        if (j < text.size() && (std::isalnum((unsigned char)text[j]) || text[j] == '_'))
            continue;
        if (v < 255) {
            any = true;
            if (v > max_gpr) max_gpr = v;
        }
    }
}

static std::vector<uint8_t> build_cubin(const KernelConfig &cfg,
                                        const std::vector<uint64_t> &code_words,
                                        const std::vector<uint32_t> &exits) {
    const unsigned sym_const0 = 2, sym_kernel = 3;
    const unsigned sh_shstr = 1, sh_str = 2, sh_sym = 3,
                   sh_const0 = 6, sh_text = 7;
    const unsigned sh_count = 8;
    const size_t code_bytes = code_words.size() * 8; // uint64 words: low,high per insn
    unsigned param_total = 0;
    std::vector<unsigned> param_offsets;
    for (unsigned sz : cfg.params) {
        unsigned align = sz >= 8 ? 8 : 4;
        param_total = (param_total + align - 1) & ~(align - 1);
        param_offsets.push_back(param_total);
        param_total += sz;
    }
    unsigned cbank_size = 0;
    if (!cfg.params.empty()) {
        cbank_size = param_total;
    }
    size_t const0_bytes = 0x160u + cbank_size;

    std::string shstr;
    shstr.push_back('\0');
    auto add_name = [&](const std::string &s) -> uint32_t {
        uint32_t off = (uint32_t)shstr.size();
        shstr += s;
        shstr.push_back('\0');
        return off;
    };
    uint32_t n_shstr = add_name(".shstrtab");
    uint32_t n_str = add_name(".strtab");
    uint32_t n_sym = add_name(".symtab");
    uint32_t n_nvinfo = add_name(".nv.info");
    uint32_t n_nvinfo_k = add_name(".nv.info." + cfg.name);
    uint32_t n_const0 = add_name(".nv.constant0." + cfg.name);
    uint32_t n_text = add_name(".text." + cfg.name);

    std::string strtab;
    strtab.push_back('\0');
    uint32_t s_text = (uint32_t)strtab.size();
    strtab += ".text." + cfg.name; strtab.push_back('\0');
    uint32_t s_const0 = (uint32_t)strtab.size();
    strtab += ".nv.constant0." + cfg.name; strtab.push_back('\0');
    uint32_t s_kernel = (uint32_t)strtab.size();
    strtab += cfg.name; strtab.push_back('\0');

    ByteBuf nvinfo, nvinfo_kernel;
    {
        uint8_t p[8];
        std::memset(p, 0, sizeof(p));
        p[0] = (uint8_t)sym_kernel; p[1] = (uint8_t)(sym_kernel >> 8);
        p[2] = (uint8_t)(sym_kernel >> 16); p[3] = (uint8_t)(sym_kernel >> 24);
        p[4] = (uint8_t)cfg.regs; p[5] = (uint8_t)(cfg.regs >> 8);
        p[6] = (uint8_t)(cfg.regs >> 16); p[7] = (uint8_t)(cfg.regs >> 24);
        put_attr_sval(nvinfo, 0x2f, p, sizeof(p)); /* EIATTR_REGCOUNT */
        std::memset(p, 0, sizeof(p));
        p[0] = (uint8_t)sym_kernel; p[1] = (uint8_t)(sym_kernel >> 8);
        p[2] = (uint8_t)(sym_kernel >> 16); p[3] = (uint8_t)(sym_kernel >> 24);
        put_attr_sval(nvinfo, 0x12, p, sizeof(p)); /* EIATTR_MIN_STACK_SIZE */
        put_attr_sval(nvinfo, 0x11, p, sizeof(p)); /* EIATTR_FRAME_SIZE */
        put_attr_sval(nvinfo, 0x12, p, sizeof(p));
    }
    {
        uint8_t p[12];
        uint32_t v = 1;
        put_attr_sval(nvinfo_kernel, 0x36, (const uint8_t *)&v, 4);
        v = 0x7cu;
        put_attr_sval(nvinfo_kernel, 0x37, (const uint8_t *)&v, 4);
        if (!cfg.params.empty()) {
            std::memset(p, 0, sizeof(p));
            p[0] = (uint8_t)sym_const0; p[1] = (uint8_t)(sym_const0 >> 8);
            p[2] = (uint8_t)(sym_const0 >> 16); p[3] = (uint8_t)(sym_const0 >> 24);
            p[4] = 0x60; p[5] = 0x01; /* base 0x160 */
            p[6] = (uint8_t)cbank_size; p[7] = (uint8_t)(cbank_size >> 8);
            put_attr_sval(nvinfo_kernel, 0x0a, p, 8);
            p[0] = 0x03; p[1] = 0x19;
            p[2] = (uint8_t)cbank_size; p[3] = (uint8_t)(cbank_size >> 8);
            nvinfo_kernel.put(p, 4);
            for (size_t i = 0; i < cfg.params.size(); i++) {
                unsigned sz = cfg.params[i];
                unsigned off = param_offsets[i];
                std::memset(p, 0, sizeof(p));
                p[4] = (uint8_t)i; p[5] = (uint8_t)(i >> 8);
                p[6] = (uint8_t)off; p[7] = (uint8_t)(off >> 8);
                uint32_t flags = ((sz / 4u) << 20) | 0x1f000u;
                p[8] = (uint8_t)flags; p[9] = (uint8_t)(flags >> 8);
                p[10] = (uint8_t)(flags >> 16); p[11] = (uint8_t)(flags >> 24);
                put_attr_sval(nvinfo_kernel, 0x17, p, sizeof(p));
            }
        }
        p[0] = 0x03; p[1] = 0x1b; p[2] = 0xff; p[3] = 0x00;
        nvinfo_kernel.put(p, 4); /* EIATTR_MAXREG_COUNT */
        {
            std::vector<uint8_t> pay;
            pay.resize(exits.size() * 4);
            for (size_t i = 0; i < exits.size(); i++) {
                pay[4*i] = (uint8_t)exits[i];
                pay[4*i+1] = (uint8_t)(exits[i] >> 8);
                pay[4*i+2] = (uint8_t)(exits[i] >> 16);
                pay[4*i+3] = (uint8_t)(exits[i] >> 24);
            }
            put_attr_sval(nvinfo_kernel, 0x1c, pay.data(), pay.size());
        }
        {
            uint8_t q[4] = {0, 0, 0, 0};
            put_attr_sval(nvinfo_kernel, 0x1e, q, 4);
        }
    }

    ByteBuf b;
    {
        static const uint8_t ident[16] = {
            0x7f, 'E', 'L', 'F', 2, 1, 1, 0x33, 7, 0, 0, 0, 0, 0, 0, 0
        };
        b.put(ident, sizeof(ident));
        b.put16(2);        /* ET_EXEC */
        b.put16(190);      /* EM_CUDA */
        b.put32(0x7c);     /* CUDA 12.4 ELF version */
        b.put64(0);        /* entry */
        b.put64(0);        /* phoff patched later */
        b.put64(0);        /* shoff patched later */
        b.put32(0x4b054b); /* SM75 flags */
        b.put16(64);
        b.put16(56);
        b.put16(3);
        b.put16(64);
        b.put16((uint16_t)sh_count);
        b.put16((uint16_t)sh_shstr);
    }
    uint64_t off_shstr = b.p.size();
    b.put_str(shstr);
    uint64_t off_str = b.p.size();
    b.put_str(strtab);
    b.align(8);
    uint64_t off_sym = b.p.size();
    b.zero(24);
    b.put32(s_text); b.put8(0x03); b.put8(0); b.put16((uint16_t)sh_text);
    b.put64(0); b.put64(0);
    b.put32(s_const0); b.put8(0x03); b.put8(0); b.put16((uint16_t)sh_const0);
    b.put64(0); b.put64(0);
    b.put32(s_kernel); b.put8(0x12); b.put8(0x10); b.put16((uint16_t)sh_text);
    b.put64(0); b.put64(code_bytes);
    b.align(4);
    uint64_t off_nvinfo = b.p.size();
    b.put(nvinfo.p.data(), nvinfo.p.size());
    b.align(4);
    uint64_t off_nvinfo_kernel = b.p.size();
    b.put(nvinfo_kernel.p.data(), nvinfo_kernel.p.size());
    b.align(4);
    uint64_t off_const0 = b.p.size();
    b.zero(const0_bytes);
    b.align(128);
    uint64_t off_text = b.p.size();
    for (uint64_t w : code_words) b.put64(w);
    b.align(8);
    uint64_t off_shoff = b.p.size();
    put_shdr(b, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    put_shdr(b, n_shstr, 3, 0, off_shstr, shstr.size(), 0, 0, 1, 0);
    put_shdr(b, n_str, 3, 0, off_str, strtab.size(), 0, 0, 1, 0);
    put_shdr(b, n_sym, 2, 0, off_sym, 4u * 24u, sh_str, sym_kernel, 8, 24);
    put_shdr(b, n_nvinfo, 0x70000000u, 0, off_nvinfo, nvinfo.p.size(),
             sh_sym, 0, 4, 0);
    put_shdr(b, n_nvinfo_k, 0x70000000u, 0x40, off_nvinfo_kernel,
             nvinfo_kernel.p.size(), sh_sym, sh_text, 4, 0);
    put_shdr(b, n_const0, 1, 0x42, off_const0, const0_bytes, 0, sh_text, 4, 0);
    put_shdr(b, n_text, 1, 6, off_text, code_bytes, sh_sym,
             ((uint32_t)cfg.regs << 24) | sym_kernel, 128, 0);
    b.align(8);
    uint64_t off_phoff = b.p.size();
    put_phdr(b, 6, 5, off_phoff, 3u * 56u, 3u * 56u, 8);
    put_phdr(b, 1, 5, off_const0,
             (off_text + code_bytes) - off_const0,
             (off_text + code_bytes) - off_const0, 8);
    put_phdr(b, 1, 5, off_phoff, 3u * 56u, 3u * 56u, 8);

    // Patch e_phoff and e_shoff.
    for (int i = 0; i < 8; i++) {
        b.p[32 + i] = (uint8_t)((off_phoff >> (8u * i)) & 0xffu);
        b.p[40 + i] = (uint8_t)((off_shoff >> (8u * i)) & 0xffu);
    }
    return b.p;
}

static void assemble_file(const std::string &in_path, const std::string &out_path,
                          bool check_only) {
    std::string src = read_file(in_path);
    std::vector<std::string> lines;
    {
        size_t start = 0;
        while (start <= src.size()) {
            size_t pos = src.find('\n', start);
            std::string line = pos == std::string::npos ? src.substr(start)
                                                        : src.substr(start, pos - start);
            if (!line.empty() && line.back() == '\r') line.pop_back();
            lines.push_back(line);
            if (pos == std::string::npos) break;
            start = pos + 1;
        }
    }

    KernelConfig cfg;
    std::map<std::string, uint64_t> labels;
    std::vector<AsmStmt> stmts;
    uint64_t cur_off = 0;

    for (size_t li = 0; li < lines.size(); li++) {
        int lineno = (int)li + 1;
        std::string line = trim(strip_comment(lines[li]));
        if (line.empty()) continue;
        // Leading labels.
        while (true) {
            size_t colon = line.find(':');
            if (colon == std::string::npos) break;
            std::string pref = line.substr(0, colon);
            if (pref.empty() || !label_chars_ok(pref)) break;
            // A colon inside a bracket control code is not a label.
            bool has_space = false;
            for (char c : pref) if (std::isspace((unsigned char)c)) has_space = true;
            if (has_space) break;
            if (labels.find(pref) != labels.end())
                throw AsmError(lineno, "duplicate label '" + pref + "'");
            labels[pref] = cur_off;
            line = trim(line.substr(colon + 1));
            if (line.empty()) break;
        }
        if (line.empty()) continue;
        if (line[0] == '.') {
            size_t sp = 0;
            while (sp < line.size() && !std::isspace((unsigned char)line[sp])) sp++;
            std::string dname = line.substr(0, sp);
            std::string arg = trim(line.substr(sp));
            std::string dl = lower_copy(dname);
            if (dl == ".kernel") {
                if (cfg.has_kernel) throw AsmError(lineno, "duplicate .kernel directive");
                if (arg.empty() || arg.find_first_of(" \t,") != std::string::npos ||
                    !valid_kernel_name(arg))
                    throw AsmError(lineno, "invalid kernel name '" + arg + "'");
                cfg.name = arg;
                cfg.has_kernel = true;
            } else if (dl == ".regs") {
                if (cfg.has_regs) throw AsmError(lineno, "duplicate .regs directive");
                char *end = nullptr;
                long v = std::strtol(arg.c_str(), &end, 10);
                if (end == arg.c_str() || *end != '\0' || v < 1 || v > 255)
                    throw AsmError(lineno, "invalid .regs value '" + arg + "'");
                cfg.regs = (unsigned)v;
                cfg.has_regs = true;
            } else if (dl == ".param") {
                if (arg.empty()) throw AsmError(lineno, ".param needs a size");
                std::string cur;
                std::vector<std::string> parts;
                for (char c : arg) {
                    if (c == ',') { parts.push_back(trim(cur)); cur.clear(); }
                    else cur.push_back(c);
                }
                parts.push_back(trim(cur));
                for (auto &ps : parts) {
                    char *end = nullptr;
                    long v = std::strtol(ps.c_str(), &end, 10);
                    if (ps.empty() || end == ps.c_str() || *end != '\0' ||
                        v <= 0 || (v % 4) != 0 || v > 4096)
                        throw AsmError(lineno, "invalid parameter size '" + ps + "'");
                    cfg.params.push_back((unsigned)v);
                }
            } else {
                throw AsmError(lineno, "unknown directive '" + dname + "'");
            }
            continue;
        }
        stmts.push_back({line, lineno});
        cur_off += 16;
    }
    if (!cfg.has_kernel) throw AsmError(0, "missing .kernel directive");

    std::vector<uint64_t> code_words;
    std::vector<uint32_t> exits;
    unsigned max_gpr = 0;
    bool any_gpr = false;
    const uint64_t default_ctrl = parse_ctrl("B------:R-:W-:-:S11");

    for (size_t i = 0; i < stmts.size(); i++) {
        int lineno = stmts[i].line;
        uint64_t addr = (uint64_t)i * 16u;
        std::string text = trim(stmts[i].text);
        uint64_t ctrl = default_ctrl;
        if (!text.empty() && text[0] == '[') {
            size_t close = text.find(']');
            if (close == std::string::npos)
                throw AsmError(lineno, "unterminated control code");
            try {
                ctrl = parse_ctrl(text.substr(0, close + 1));
            } catch (const std::exception &e) {
                throw AsmError(lineno, e.what());
            }
            text = trim(text.substr(close + 1));
        }
        std::string resolved;
        try {
            resolved = resolve_labels(text, labels);
        } catch (const std::exception &e) {
            throw AsmError(lineno, e.what());
        }
        scan_max_gpr(resolved, max_gpr, any_gpr);

        ParsedInsn ins;
        const HassKey *key = nullptr;
        std::string last_err;
        // First pass: CuAssembler-compatible classification.  If that key is
        // absent, retry with bare decimal integers treated as II immediates.
        for (int mode = 0; mode < 2 && key == nullptr; mode++) {
            try {
                ParsedInsn cur = parse_instruction(resolved, addr, mode == 1);
                const HassKey *k = find_key(cur.key);
                if (k) { ins = cur; key = k; }
                else {
                    std::string cand = list_key_candidates(cur.op);
                    last_err = "unknown instruction form '" + cur.key + "'";
                    if (!cand.empty()) last_err += "; known forms: " + cand;
                }
            } catch (const std::exception &e) {
                last_err = e.what();
            }
        }
        if (key == nullptr) throw AsmError(lineno, last_err);
        {
            bool has_reuse = false;
            for (const auto &m : ins.mods)
                if (m.size() >= 6 && m.compare(m.size() - 6, 6, "_reuse") == 0)
                    has_reuse = true;
            uint64_t usched = ctrl & 0x1f;
            if (has_reuse && (usched < 17 || usched > 27))
                throw AsmError(lineno,
                    ".reuse operand requires usched_info 17..27 "
                    "(e.g. yield '-' and stall 1..11, such as S11)");
        }
        uint64_t code[2];
        try {
            encode_insn(*key, ins.vals, ins.mods, ctrl, code);
        } catch (const std::exception &e) {
            throw AsmError(lineno, e.what());
        }
        code_words.push_back(code[0]);
        code_words.push_back(code[1]);
        if (ins.op == "EXIT") {
            if (addr > 0xffffffffULL)
                throw AsmError(lineno, "kernel text too large for EXIT offset attribute");
            exits.push_back((uint32_t)addr);
        }
    }

    unsigned min_regs = any_gpr ? max_gpr + 3 : 4;
    if (min_regs < 4) min_regs = 4;
    if (!cfg.has_regs) {
        cfg.regs = min_regs;
        if (cfg.regs > 255)
            throw AsmError(0, "kernel needs more than 255 registers");
    } else if (cfg.regs < min_regs) {
        throw AsmError(0, "declared .regs " + std::to_string(cfg.regs) +
                          " is too small: SM75 requires at least " +
                          std::to_string(min_regs) + " for the highest register used");
    }
    if (exits.size() * 4 > 0xffffu)
        throw AsmError(0, "too many EXIT instructions for ELF attributes");
    if (check_only) return;
    std::vector<uint8_t> cubin = build_cubin(cfg, code_words, exits);
    std::ofstream out(out_path, std::ios::binary);
    if (!out) throw std::runtime_error("cannot open output file '" + out_path + "'");
    out.write((const char *)cubin.data(), (std::streamsize)cubin.size());
    if (!out) throw std::runtime_error("failed to write output file '" + out_path + "'");
}

static void print_usage(const char *argv0) {
    std::fprintf(stderr,
        "usage: %s [options] <input.s> [-o <output.cubin>]\n"
        "Assemble HASS (human-readable Turing SM75 SASS) to CUDA ELF cubin.\n"
        "Options:\n"
        "  -o FILE             output cubin (default: input basename + .cubin)\n"
        "  --check             validate only; do not write a cubin\n"
        "  --selftest          internal parser/encoder regression test\n"
        "  --version           print version\n"
        "  -h, --help          show this help\n",
        argv0);
}

static const char *VERSION_STRING = "hassasm 1.1 (SM75 / Turing)";

int main(int argc, char **argv) {
    if (argc == 2 && std::string(argv[1]) == "--selftest")
        return selftest_builtin();
    std::string input, output;
    bool check_only = false;
    for (int i = 1; i < argc; i++) {
        std::string a = argv[i];
        if (a == "-h" || a == "--help") { print_usage(argv[0]); return 0; }
        if (a == "--version") { std::printf("%s\n", VERSION_STRING); return 0; }
        if (a == "--check") { check_only = true; continue; }
        if (a == "-o") {
            if (i + 1 >= argc) { print_usage(argv[0]); return 2; }
            output = argv[++i];
        } else if (!a.empty() && a[0] == '-') {
            std::fprintf(stderr, "%s: unknown option '%s'\n", argv[0], a.c_str());
            print_usage(argv[0]);
            return 2;
        } else if (input.empty()) {
            input = a;
        } else {
            std::fprintf(stderr, "%s: multiple input files are not supported\n", argv[0]);
            return 2;
        }
    }
    if (input.empty()) { print_usage(argv[0]); return 2; }
    if (output.empty() && !check_only) {
        size_t dot = input.rfind('.');
        size_t slash = input.rfind('/');
        if (dot != std::string::npos && (slash == std::string::npos || dot > slash))
            output = input.substr(0, dot) + ".cubin";
        else
            output = input + ".cubin";
    }
    try {
        assemble_file(input, output, check_only);
    } catch (const AsmError &e) {
        if (e.line > 0)
            std::fprintf(stderr, "%s:%d: error: %s\n", input.c_str(), e.line, e.what());
        else
            std::fprintf(stderr, "%s: error: %s\n", input.c_str(), e.what());
        return 1;
    } catch (const std::exception &e) {
        std::fprintf(stderr, "%s: error: %s\n", input.c_str(), e.what());
        return 1;
    }
    return 0;
}
