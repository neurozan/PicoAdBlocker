#include "list_verify.h"

#include <string.h>

#include "list_format.h"

uint32_t list_crc32(uint32_t crc, const uint8_t *data, size_t len)
{
    // Half-byte table: 64 bytes of constants, two lookups per byte.
    static const uint32_t table[16] = {
        0x00000000u, 0x1DB71064u, 0x3B6E20C8u, 0x26D930ACu,
        0x76DC4190u, 0x6B6B51F4u, 0x4DB26158u, 0x5005713Cu,
        0xEDB88320u, 0xF00F9344u, 0xD6D6A3E8u, 0xCB61B38Cu,
        0x9B64C2B0u, 0x86D3D2D4u, 0xA00AE278u, 0xBDBDF21Cu,
    };
    crc = ~crc;
    for (size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        crc = (crc >> 4) ^ table[crc & 15u];
        crc = (crc >> 4) ^ table[crc & 15u];
    }
    return ~crc;
}

bool list_manifest_parse(const uint8_t *buf, size_t len,
                         list_manifest_t *out)
{
    static const uint8_t zero[30];

    if (len != LIST_MANIFEST_SIZE || memcmp(buf, "HZBM", 4) != 0 ||
        list_rd16(buf + 4) != LIST_FORMAT ||
        list_rd16(buf + 6) != LIST_HASH_FNV1A64_RTL ||
        list_rd16(buf + 32) != LIST_SECTOR_COUNT ||
        memcmp(buf + 34, zero, sizeof zero) != 0) {
        return false;
    }

    const uint32_t count = list_rd32(buf + 8);
    const uint32_t list_id = list_rd32(buf + 12);
    if (count < LIST_MIN_COUNT ||
        count > LIST_SECTOR_COUNT * LIST_SECTOR_CAPACITY ||
        (list_id != LIST_ID_MINI && list_id != LIST_ID_PRO)) {
        return false;
    }

    if (out) {
        out->count = count;
        out->list_id = list_id;
        out->build_time = list_rd64(buf + 16);
        out->source_version = list_rd64(buf + 24);
    }
    return true;
}

bool list_sector_valid(const uint8_t *sector, unsigned index)
{
    if (memcmp(sector, "HZSE", 4) != 0 || list_rd16(sector + 6) != index) {
        return false;
    }
    const size_t count = list_rd16(sector + 4);
    if (count > LIST_SECTOR_CAPACITY) {
        return false;
    }

    const uint8_t *entries = sector + LIST_SECTOR_HEADER;
    for (size_t i = 1; i < count; ++i) {
        if (list_rd40(entries + (i - 1) * LIST_ENTRY_SIZE) >=
            list_rd40(entries + i * LIST_ENTRY_SIZE)) {
            return false;
        }
    }

    uint32_t crc = list_crc32(0, sector, 8);
    crc = list_crc32(crc, entries, count * LIST_ENTRY_SIZE);
    return crc == list_rd32(sector + 8);
}
