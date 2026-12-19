/** Crypto adapter, flash model, CAN wire format and provisioning. */
#include <cstring>

#include <gtest/gtest.h>
#include <linux/can.h>

#include "aegis/crc32.h"
#include "aegis/crypto.h"
#include "bench.hpp"
#include "can_wire.h"

using bench::Bytes;

namespace
{

Bytes hex(const char *text)
{
    Bytes out;
    for (size_t i = 0U; text[i] != '\0' && text[i + 1] != '\0'; i += 2U) {
        out.push_back(static_cast<uint8_t>(std::stoul(std::string(text + i, 2U), nullptr, 16)));
    }
    return out;
}

const uint8_t *bytes(const char *text)
{
    return reinterpret_cast<const uint8_t *>(text);
}

} // namespace

// @verifies SWR-PLT-003
TEST(Crypto, KnownAnswers)
{
    EXPECT_EQ(aegis_crc32(bytes("123456789"), 9U), 0xCBF43926U);

    uint8_t out[32];
    ASSERT_TRUE(crypto_sha256(bytes("abc"), 3U, out));
    EXPECT_EQ(Bytes(out, out + 32),
              hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));

    /* RFC 4231, test case 2 */
    ASSERT_TRUE(
        crypto_hmac_sha256(bytes("Jefe"), 4U, bytes("what do ya want for nothing?"), 28U, out));
    EXPECT_EQ(Bytes(out, out + 32),
              hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"));
}

// @verifies SWR-PLT-003 SWR-UPD-001
TEST(Crypto, SignatureVerificationRejectsAnyModification)
{
    const auto key = bench::oemKey().publicKey();
    uint8_t digest[32];
    ASSERT_TRUE(crypto_sha256(bytes("firmware"), 8U, digest));
    auto signature = bench::oemKey().sign(digest);

    EXPECT_TRUE(crypto_ecdsa_p256_verify(key.data(), digest, signature.data()));
    signature[10] ^= 0x01U;
    EXPECT_FALSE(crypto_ecdsa_p256_verify(key.data(), digest, signature.data()));
    signature[10] ^= 0x01U;
    digest[0] ^= 0x80U;
    EXPECT_FALSE(crypto_ecdsa_p256_verify(key.data(), digest, signature.data()));

    auto broken = key;
    broken[64] ^= 0x01U; /* no longer a point on the curve */
    EXPECT_FALSE(crypto_ecdsa_p256_verify(broken.data(), digest, signature.data()));
    auto compressed = key;
    compressed[0] = 0x02U; /* only uncompressed points are accepted */
    EXPECT_FALSE(crypto_ecdsa_p256_verify(compressed.data(), digest, signature.data()));
    const std::array<uint8_t, 65> zero{};
    EXPECT_FALSE(crypto_ecdsa_p256_verify(zero.data(), digest, signature.data()));
}

// @verifies SWR-PLT-003
TEST(Crypto, ConstantTimeComparison)
{
    const uint8_t a[4] = {1U, 2U, 3U, 4U};
    const uint8_t b[4] = {1U, 2U, 3U, 5U};
    EXPECT_TRUE(crypto_equal_constant_time(a, a, 4U));
    EXPECT_FALSE(crypto_equal_constant_time(a, b, 4U));
}

// @verifies SWR-PLT-002
TEST(FlashModel, EnforcesEraseBeforeProgramAndAlignment)
{
    bench::Flash flash;
    const flash_dev_t *dev = flash.device();
    const uint8_t data[16] = {0x11U, 0x22U};

    EXPECT_EQ(dev->program(dev->ctx, 0x4000U, data, 16U), AEGIS_OK);
    EXPECT_EQ(dev->program(dev->ctx, 0x4000U, data, 8U), AEGIS_ERR_FLASH) << "ECC: program once";
    EXPECT_EQ(dev->program(dev->ctx, 0x4004U, data, 8U), AEGIS_ERR_PARAM);
    EXPECT_EQ(dev->program(dev->ctx, 0x4010U, data, 5U), AEGIS_ERR_PARAM);
    EXPECT_EQ(dev->erase_sector(dev->ctx, 0x4008U), AEGIS_ERR_PARAM);
    EXPECT_EQ(dev->erase_sector(dev->ctx, 0x4000U), AEGIS_OK);
    EXPECT_EQ(dev->program(dev->ctx, 0x4000U, data, 8U), AEGIS_OK);

    uint8_t out[8];
    EXPECT_EQ(dev->read(dev->ctx, dev->size - 4U, out, 8U), AEGIS_ERR_PARAM);
}

// @verifies SWR-PLT-002 SWR-UPD-005
TEST(FlashModel, PowerCutTearsTheOperationAndStopsTheDevice)
{
    bench::Flash flash;
    const flash_dev_t *dev = flash.device();
    const uint8_t data[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};

    flash_sim_set_power_budget(&flash.sim, 1);
    EXPECT_EQ(dev->program(dev->ctx, 0x4000U, data, 16U), AEGIS_ERR_FLASH);
    EXPECT_EQ(flash.memory[0x4000U + 7U], 0x00U) << "first phrase complete";
    EXPECT_EQ(flash.memory[0x4000U + 8U], 0x00U) << "second phrase partially written";
    EXPECT_EQ(flash.memory[0x4000U + 12U], 0xFFU);
    uint8_t out[8];
    EXPECT_EQ(dev->read(dev->ctx, 0x4000U, out, 8U), AEGIS_ERR_FLASH);

    flash_sim_restore_power(&flash.sim);
    EXPECT_EQ(dev->read(dev->ctx, 0x4000U, out, 8U), AEGIS_OK);
}

// @verifies SWR-TP-001
TEST(CanWire, RoundTripsClassicAndFdFrames)
{
    for (const bool fd : {false, true}) {
        can_frame_t frame{};
        frame.id = 0x7E8U;
        frame.fd = fd;
        frame.len = fd ? 64U : 8U;
        for (uint8_t i = 0U; i < frame.len; ++i) {
            frame.data[i] = i;
        }
        struct canfd_frame wire;
        const size_t size = can_wire_encode(&frame, &wire);
        EXPECT_EQ(size, fd ? CANFD_MTU : CAN_MTU);

        can_frame_t decoded{};
        ASSERT_TRUE(can_wire_decode(&wire, size, &decoded));
        EXPECT_EQ(decoded.id, frame.id);
        EXPECT_EQ(decoded.len, frame.len);
        EXPECT_EQ(decoded.fd, fd);
        EXPECT_EQ(std::memcmp(decoded.data, frame.data, frame.len), 0);
    }
}

// @verifies SWR-TP-002
TEST(CanWire, RejectsFramesTheStackDoesNotHandle)
{
    struct canfd_frame wire {
    };
    can_frame_t frame{};
    for (const canid_t flags : {CAN_EFF_FLAG, CAN_RTR_FLAG, CAN_ERR_FLAG}) {
        wire.can_id = 0x7E0U | flags;
        wire.len = 8U;
        EXPECT_FALSE(can_wire_decode(&wire, CAN_MTU, &frame));
    }
    wire.can_id = 0x7E0U;
    wire.len = 12U;
    EXPECT_FALSE(can_wire_decode(&wire, CAN_MTU, &frame)) << "classic frames carry at most 8";
    wire.len = 8U;
    EXPECT_FALSE(can_wire_decode(&wire, 20U, &frame)) << "unknown datagram size";
}

// @verifies SWR-PLT-001
TEST(Provisioning, IsWriteOnceAndDetectsCorruption)
{
    bench::Flash flash;
    provisioning_t identity{};
    identity.hw_id = bench::kHwId;

    EXPECT_EQ(provisioning_read(flash.device(), &identity), AEGIS_ERR_CORRUPT) << "blank part";
    identity.hw_id = bench::kHwId;
    ASSERT_EQ(provisioning_write(flash.device(), &identity), AEGIS_OK);
    EXPECT_EQ(provisioning_write(flash.device(), &identity), AEGIS_ERR_STATE);

    provisioning_t read{};
    ASSERT_EQ(provisioning_read(flash.device(), &read), AEGIS_OK);
    EXPECT_EQ(read.hw_id, bench::kHwId);
    flash.memory[20] ^= 0x01U;
    EXPECT_EQ(provisioning_read(flash.device(), &read), AEGIS_ERR_CORRUPT);
}
