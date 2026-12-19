/** Secure boot, A/B slot lifecycle, anti-rollback and the download state machine. */
#include <algorithm>
#include <array>

#include <gtest/gtest.h>

#include "aegis/byteorder.h"
#include "bench.hpp"

using bench::Bytes;
using bench::ImageSpec;

namespace
{

class BootUpdate : public ::testing::Test
{
  protected:
    bench::Flash flash;
    nvm_t nvm{};
    std::array<uint8_t, 65> publicKey = bench::oemKey().publicKey();
    boot_ctx_t boot{};
    update_t update{};

    void SetUp() override
    {
        bench::provision(flash);
        mount();
    }

    void mount()
    {
        ASSERT_EQ(nvm_mount(&nvm, flash.device()), AEGIS_OK);
        boot = {flash.device(), &flash.layout, bench::kHwId, publicKey.data(), &nvm};
        update_init(&update, &boot);
    }

    void erase()
    {
        ASSERT_EQ(update_erase_start(&update), AEGIS_OK);
        aegis_status_t status = AEGIS_PENDING;
        while (status == AEGIS_PENDING) {
            status = update_erase_step(&update);
        }
        ASSERT_EQ(status, AEGIS_OK);
    }

    image_result_t install(const Bytes &image, size_t block = 512U)
    {
        erase();
        EXPECT_EQ(update_download_begin(&update, UPDATE_DOWNLOAD_ADDRESS,
                                        static_cast<uint32_t>(image.size())),
                  AEGIS_OK);
        for (size_t at = 0U; at < image.size(); at += block) {
            const auto length = static_cast<uint32_t>(std::min(block, image.size() - at));
            EXPECT_EQ(update_download_write(&update, image.data() + at, length), AEGIS_OK);
        }
        EXPECT_EQ(update_download_finish(&update), AEGIS_OK);
        image_result_t result = update_verify_start(&update);
        while (result == IMAGE_PENDING) {
            result = update_verify_step(&update);
        }
        return result;
    }

    boot_decision_t select()
    {
        boot_decision_t decision{};
        EXPECT_EQ(boot_select(&boot, &decision), AEGIS_OK);
        return decision;
    }

    Bytes slot(uint8_t index) const
    {
        const auto begin = flash.memory.begin() + aegis_slot_address(&flash.layout, index);
        return Bytes(begin, begin + flash.layout.slot_size);
    }

    void corruptPayload(uint8_t index)
    {
        flash.memory[aegis_slot_address(&flash.layout, index) + IMAGE_HEADER_SIZE + 100U] ^= 1U;
    }
};

} // namespace

// @verifies SWR-UPD-001
TEST_F(BootUpdate, FactoryImageBootsFromSlotA)
{
    const boot_decision_t decision = select();
    EXPECT_EQ(decision.slot, AEGIS_SLOT_A);
    EXPECT_EQ(decision.reason, BOOT_REASON_CONFIRMED);
    EXPECT_EQ(decision.sw_version, 0x010000U);
}

// @verifies SWR-UPD-006 SWR-UPD-003
TEST_F(BootUpdate, ActivationArmsATrialAndConfirmationRaisesTheFloor)
{
    ASSERT_EQ(install(bench::makeImage(ImageSpec{})), IMAGE_OK);
    mount();
    EXPECT_EQ(select().slot, AEGIS_SLOT_A) << "verified but not activated";

    ASSERT_EQ(install(bench::makeImage(ImageSpec{})), IMAGE_OK);
    ASSERT_EQ(update_activate(&update), IMAGE_OK);
    mount();
    const boot_decision_t trial = select();
    EXPECT_EQ(trial.slot, AEGIS_SLOT_B);
    EXPECT_EQ(trial.reason, BOOT_REASON_TRIAL);
    EXPECT_EQ(nvm.current.trial_attempts_left, BOOT_TRIAL_ATTEMPTS - 1U);
    EXPECT_EQ(nvm.current.min_security_version, 1U) << "floor waits for confirmation";

    ASSERT_EQ(boot_confirm(&boot, AEGIS_SLOT_B), AEGIS_OK);
    EXPECT_EQ(nvm.current.confirmed_slot, AEGIS_SLOT_B);
    EXPECT_EQ(nvm.current.min_security_version, 2U);
    EXPECT_EQ(select().reason, BOOT_REASON_CONFIRMED);
    EXPECT_EQ(boot_confirm(&boot, AEGIS_SLOT_B), AEGIS_ERR_STATE) << "nothing pending";
}

// @verifies SWR-UPD-006 SWR-DIA-007
TEST_F(BootUpdate, UnconfirmedTrialRollsBackAfterThreeBoots)
{
    ASSERT_EQ(install(bench::makeImage(ImageSpec{})), IMAGE_OK);
    ASSERT_EQ(update_activate(&update), IMAGE_OK);
    for (uint32_t attempt = 0U; attempt < BOOT_TRIAL_ATTEMPTS; ++attempt) {
        mount();
        EXPECT_EQ(select().slot, AEGIS_SLOT_B) << attempt;
    }
    mount();
    const boot_decision_t decision = select();
    EXPECT_EQ(decision.slot, AEGIS_SLOT_A);
    EXPECT_TRUE(decision.rolled_back);
    EXPECT_EQ(nvm.current.slot_state[AEGIS_SLOT_B], SLOT_REJECTED);
    EXPECT_EQ(nvm.current.dtc_status[DTC_SOFTWARE_ROLLBACK], DTC_STATUS_FAILED_CONFIRMED);
}

// @verifies SWR-UPD-001 SWR-UPD-002 SWR-UPD-003
TEST_F(BootUpdate, VerificationRejectsInvalidImages)
{
    struct Case {
        const char *name;
        Bytes image;
        image_result_t expected;
    };
    const bench::SigningKey foreignKey;
    Bytes tamperedPayload = bench::makeImage(ImageSpec{});
    tamperedPayload.back() ^= 0x01U;
    Bytes tamperedHeader = bench::makeImage(ImageSpec{});
    tamperedHeader[12] ^= 0x01U; /* sw_version is covered by the signature */
    Bytes badMagic = bench::makeImage(ImageSpec{});
    badMagic[0] = 'X';
    Bytes truncated = bench::makeImage(ImageSpec{});
    truncated.resize(truncated.size() - 64U);

    ImageSpec otherHardware;
    otherHardware.hwId = 0x00B20002U;
    ImageSpec old;
    old.securityVersion = 0U;

    const Case cases[] = {
        {"tampered payload", tamperedPayload, IMAGE_ERR_DIGEST},
        {"tampered header", tamperedHeader, IMAGE_ERR_SIGNATURE},
        {"foreign key", bench::makeImage(ImageSpec{}, foreignKey), IMAGE_ERR_SIGNATURE},
        {"other hardware", bench::makeImage(otherHardware), IMAGE_ERR_HW_MISMATCH},
        {"older security version", bench::makeImage(old), IMAGE_ERR_ROLLBACK},
        {"bad magic", badMagic, IMAGE_ERR_HEADER},
        {"length differs from header", truncated, IMAGE_ERR_HEADER},
    };
    for (const Case &c : cases) {
        EXPECT_EQ(install(c.image), c.expected) << c.name;
        EXPECT_EQ(nvm.current.slot_state[AEGIS_SLOT_B], SLOT_REJECTED) << c.name;
        EXPECT_EQ(update_activate(&update), IMAGE_ERR_STATE) << c.name;
    }
}

// @verifies SWR-UPD-003
TEST_F(BootUpdate, EqualSecurityVersionIsAccepted)
{
    ImageSpec spec;
    spec.securityVersion = 1U;
    EXPECT_EQ(install(bench::makeImage(spec)), IMAGE_OK);
}

// @verifies SWR-UPD-004
TEST_F(BootUpdate, UpdateNeverTouchesTheConfirmedSlot)
{
    const Bytes before = slot(AEGIS_SLOT_A);
    ASSERT_EQ(install(bench::makeImage(ImageSpec{})), IMAGE_OK);
    ASSERT_EQ(update_activate(&update), IMAGE_OK);
    EXPECT_EQ(slot(AEGIS_SLOT_A), before);
}

// @verifies SWR-UPD-005
TEST_F(BootUpdate, EraseInvalidatesTheTargetBeforeTouchingIt)
{
    ASSERT_EQ(install(bench::makeImage(ImageSpec{})), IMAGE_OK);
    ASSERT_EQ(update_activate(&update), IMAGE_OK);
    ASSERT_EQ(update_erase_start(&update), AEGIS_OK);
    EXPECT_EQ(nvm.current.slot_state[AEGIS_SLOT_B], SLOT_EMPTY);
    EXPECT_EQ(nvm.current.trial_slot, AEGIS_SLOT_NONE) << "a new download cancels the trial";
}

// @verifies SWR-DIA-006
TEST_F(BootUpdate, UnalignedBlocksAreAssembledIntoPhrases)
{
    ImageSpec spec;
    spec.payloadSize = 3001U; /* not a multiple of the 8 byte phrase */
    EXPECT_EQ(install(bench::makeImage(spec), 13U), IMAGE_OK);
}

TEST_F(BootUpdate, DownloadRejectsWrongAddressSizeAndSequence)
{
    EXPECT_EQ(update_download_begin(&update, UPDATE_DOWNLOAD_ADDRESS, 1000U), AEGIS_ERR_STATE);
    erase();
    EXPECT_EQ(update_download_begin(&update, 0x1234U, 1000U), AEGIS_ERR_PARAM);
    EXPECT_EQ(update_download_begin(&update, UPDATE_DOWNLOAD_ADDRESS, IMAGE_HEADER_SIZE),
              AEGIS_ERR_PARAM);
    EXPECT_EQ(update_download_begin(&update, UPDATE_DOWNLOAD_ADDRESS, bench::kSlotSize + 8U),
              AEGIS_ERR_PARAM);
    ASSERT_EQ(update_download_begin(&update, UPDATE_DOWNLOAD_ADDRESS, 200U), AEGIS_OK);
    const Bytes data(300U, 0xABU);
    EXPECT_EQ(update_download_write(&update, data.data(), 300U), AEGIS_ERR_PARAM);
    EXPECT_EQ(update_download_finish(&update), AEGIS_ERR_STATE) << "not everything received";
}

// @verifies SWR-UPD-001 SWR-DIA-007
TEST_F(BootUpdate, CorruptedConfirmedImageFallsBackToTheOtherSlot)
{
    ImageSpec spec;
    spec.securityVersion = 1U; /* does not raise the floor above the factory image */
    ASSERT_EQ(install(bench::makeImage(spec)), IMAGE_OK);
    ASSERT_EQ(update_activate(&update), IMAGE_OK);
    ASSERT_EQ(select().slot, AEGIS_SLOT_B);
    ASSERT_EQ(boot_confirm(&boot, AEGIS_SLOT_B), AEGIS_OK);

    corruptPayload(AEGIS_SLOT_B);
    mount();
    const boot_decision_t decision = select();
    EXPECT_EQ(decision.slot, AEGIS_SLOT_A);
    EXPECT_EQ(decision.reason, BOOT_REASON_FALLBACK);
    EXPECT_EQ(nvm.current.confirmed_slot, AEGIS_SLOT_A);
    EXPECT_EQ(nvm.current.slot_state[AEGIS_SLOT_B], SLOT_REJECTED);
    EXPECT_EQ(nvm.current.dtc_status[DTC_MEMORY_INTEGRITY], DTC_STATUS_FAILED_CONFIRMED);
}

// @verifies SWR-UPD-003 SWR-UPD-008
TEST_F(BootUpdate, FallbackNeverBreaksAntiRollback)
{
    ASSERT_EQ(install(bench::makeImage(ImageSpec{})), IMAGE_OK); /* security version 2 */
    ASSERT_EQ(update_activate(&update), IMAGE_OK);
    ASSERT_EQ(select().slot, AEGIS_SLOT_B);
    ASSERT_EQ(boot_confirm(&boot, AEGIS_SLOT_B), AEGIS_OK);

    corruptPayload(AEGIS_SLOT_B);
    mount();
    const boot_decision_t decision = select();
    EXPECT_EQ(decision.slot, AEGIS_SLOT_NONE) << "the older slot A must not be booted";
    EXPECT_EQ(decision.reason, BOOT_REASON_NO_VALID_APPLICATION);

    ASSERT_EQ(install(bench::makeImage(ImageSpec{})), IMAGE_OK) << "recovery by reprogramming";
    ASSERT_EQ(update_activate(&update), IMAGE_OK);
    EXPECT_EQ(select().reason, BOOT_REASON_TRIAL);
}

// @verifies SWR-UPD-008
TEST_F(BootUpdate, NoValidImageStaysInTheBootloader)
{
    corruptPayload(AEGIS_SLOT_A);
    const boot_decision_t decision = select();
    EXPECT_EQ(decision.slot, AEGIS_SLOT_NONE);
    EXPECT_EQ(nvm.current.confirmed_slot, AEGIS_SLOT_NONE);
    EXPECT_EQ(install(bench::makeImage(ImageSpec{})), IMAGE_OK);
    EXPECT_EQ(update.target, AEGIS_SLOT_A);
}

// @verifies SWR-UPD-001
TEST(ImageHeader, EveryStructuralFieldIsValidated)
{
    const Bytes good = bench::makeImage(ImageSpec{});
    image_header_t header{};
    ASSERT_EQ(image_parse_header(good.data(), bench::kSlotSize, &header), IMAGE_OK);
    EXPECT_EQ(header.payload_size, 2048U);

    struct Mutation {
        const char *name;
        size_t offset;
        uint8_t value;
    };
    const Mutation mutations[] = {
        {"magic", 3U, 'X'},           {"header version", 4U, 2U},   {"header size", 6U, 127U},
        {"reserved word 1", 24U, 1U}, {"reserved word 2", 31U, 1U},
    };
    for (const Mutation &m : mutations) {
        Bytes bad = good;
        bad[m.offset] = m.value;
        EXPECT_EQ(image_parse_header(bad.data(), bench::kSlotSize, &header), IMAGE_ERR_HEADER)
            << m.name;
    }
    Bytes empty = good;
    aegis_put_le32(&empty[20], 0U);
    EXPECT_EQ(image_parse_header(empty.data(), bench::kSlotSize, &header), IMAGE_ERR_HEADER);
    Bytes huge = good;
    aegis_put_le32(&huge[20], 0xFFFFFFFFU); /* must not overflow the bounds check */
    EXPECT_EQ(image_parse_header(huge.data(), bench::kSlotSize, &header), IMAGE_ERR_HEADER);
    EXPECT_EQ(image_parse_header(good.data(), IMAGE_HEADER_SIZE, &header), IMAGE_ERR_HEADER)
        << "no room for a payload";
    EXPECT_EQ(image_parse_header(good.data(), 2048U + IMAGE_HEADER_SIZE, &header), IMAGE_OK)
        << "exactly full";
    EXPECT_EQ(image_parse_header(good.data(), 2047U + IMAGE_HEADER_SIZE, &header),
              IMAGE_ERR_HEADER);
}
