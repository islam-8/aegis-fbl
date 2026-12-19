/** Input validation of every service, and behaviour under flash, RNG and config faults. */
#include <gtest/gtest.h>

#include "aegis/byteorder.h"
#include "bench.hpp"

using bench::Bytes;
using bench::EcuBench;
using bench::ImageSpec;

namespace
{

Bytes nrc(uint8_t sid, uint8_t code)
{
    return {0x7FU, sid, code};
}

Bytes operator+(Bytes head, const Bytes &tail)
{
    head.insert(head.end(), tail.begin(), tail.end());
    return head;
}

Bytes target(uint32_t address, uint32_t size)
{
    Bytes out(8U);
    aegis_put_be32(out.data(), address);
    aegis_put_be32(out.data() + 4, size);
    return out;
}

struct Case {
    Bytes request;
    uint8_t code;
};

void expectAll(EcuBench &ecu, const std::vector<Case> &cases)
{
    for (const Case &c : cases) {
        EXPECT_EQ(ecu.request(c.request), nrc(c.request[0], c.code))
            << "service 0x" << std::hex << int{c.request[0]} << " length " << std::dec
            << c.request.size();
    }
}

/* Flash that fails on demand: the n-th read, any program, any erase, or corrupts a program. */
class FaultyFlash
{
  public:
    explicit FaultyFlash(bench::Flash &inner) : inner_(inner)
    {
        device_ = {&erase, &program, &read, this, inner.sim.dev.size};
    }
    const flash_dev_t *device() const
    {
        return &device_;
    }
    void failReadNumber(int n)
    {
        reads_ = 0;
        failRead_ = n;
    }
    void failPrograms(bool on)
    {
        failProgram_ = on;
    }
    void failErases(bool on)
    {
        failErase_ = on;
    }
    void corruptPrograms(bool on)
    {
        corrupt_ = on;
    }
    int reads() const
    {
        return reads_;
    }
    void clear()
    {
        failRead_ = -1;
        failProgram_ = failErase_ = corrupt_ = false;
    }

  private:
    static aegis_status_t read(void *ctx, uint32_t a, uint8_t *d, uint32_t l)
    {
        auto *self = static_cast<FaultyFlash *>(ctx);
        if (self->failRead_ >= 0 && self->reads_++ == self->failRead_) {
            return AEGIS_ERR_FLASH;
        }
        if (self->failRead_ < 0) {
            ++self->reads_;
        }
        return self->inner_.sim.dev.read(self->inner_.sim.dev.ctx, a, d, l);
    }
    static aegis_status_t program(void *ctx, uint32_t a, const uint8_t *d, uint32_t l)
    {
        auto *self = static_cast<FaultyFlash *>(ctx);
        if (self->failProgram_) {
            return AEGIS_ERR_FLASH;
        }
        Bytes copy(d, d + l);
        if (self->corrupt_) {
            copy[0] ^= 0x01U; /* silent bit error on the way to the cells */
        }
        return self->inner_.sim.dev.program(self->inner_.sim.dev.ctx, a, copy.data(), l);
    }
    static aegis_status_t erase(void *ctx, uint32_t a)
    {
        auto *self = static_cast<FaultyFlash *>(ctx);
        return self->failErase_ ? AEGIS_ERR_FLASH
                                : self->inner_.sim.dev.erase_sector(self->inner_.sim.dev.ctx, a);
    }

    bench::Flash &inner_;
    flash_dev_t device_{};
    int reads_ = 0;
    int failRead_ = -1;
    bool failProgram_ = false;
    bool failErase_ = false;
    bool corrupt_ = false;
};

} // namespace

// @verifies SWR-DIA-001
TEST(Validation, ApplicationServicesRejectMalformedRequests)
{
    EcuBench ecu;
    expectAll(ecu, {{{0x10, 0x01, 0x00}, 0x13},
                    {{0x11, 0x01, 0x00}, 0x13},
                    {{0x19, 0x02}, 0x13},
                    {{0x19, 0x04, 0x09}, 0x12},
                    {{0x19, 0x01, 0x09, 0x00}, 0x13},
                    {{0x14, 0xFF, 0xFF}, 0x13},
                    {{0x3E, 0x00, 0x00}, 0x13},
                    {{0x22}, 0x13}});
    ecu.request({0x10, 0x03});
    expectAll(ecu, {{{0x28, 0x03}, 0x13},
                    {{0x28, 0x02, 0x01}, 0x12},
                    {{0x28, 0x03, 0x05}, 0x31},
                    {{0x85, 0x03}, 0x12},
                    {{0x85, 0x01, 0x00}, 0x13},
                    {{0x14, 0x00, 0x00, 0x00}, 0x31}});
    EXPECT_EQ(ecu.request({0x28, 0x01, 0x03}), (Bytes{0x68, 0x01})) << "enableRx, disableTx";
    Bytes tooMany = {0x22};
    for (int i = 0; i < 15; ++i) {
        tooMany = tooMany + Bytes{0xF1, 0x90};
    }
    EXPECT_EQ(ecu.request(tooMany), nrc(0x22, 0x14)) << "response would not fit";
}

// @verifies SWR-DIA-001 SWR-DIA-005
TEST(Validation, ProgrammingServicesRejectMalformedRequests)
{
    EcuBench ecu;
    ecu.enterProgramming();
    expectAll(ecu, {{{0x27, 0x03}, 0x12},
                    {{0x27, 0x11, 0x00}, 0x13},
                    {{0x27, 0x12, 0x00}, 0x13},
                    {{0x28, 0x02, 0x01}, 0x12},
                    {{0x85, 0x04}, 0x12}});
    ASSERT_EQ(ecu.unlock(), (Bytes{0x67, 0x12}));
    expectAll(ecu, {{{0x2E, 0xF1, 0x90, 0x00}, 0x31},
                    {{0x2E, 0xF1, 0x84, 1, 2, 3}, 0x13},
                    {{0x31, 0x01, 0xFF, 0x00}, 0x13},
                    {{0x31, 0x01, 0x02, 0x02, 0x00}, 0x13},
                    {{0x31, 0x01, 0xFF, 0x01, 0x00}, 0x13},
                    {{0x34, 0x00}, 0x13},
                    {{0x34, 0x00, 0x44, 1, 2}, 0x13},
                    {{0x36}, 0x13},
                    {{0x37, 0x00}, 0x13}});
    ASSERT_EQ(ecu.request(Bytes{0x2E, 0xF1, 0x84} + Bytes(16U, 0x41U)), (Bytes{0x6E, 0xF1, 0x84}));
    expectAll(ecu,
              {{Bytes{0x31, 0x01, 0xFF, 0x00} + target(0x1234U, 1000U), 0x31},
               {Bytes{0x31, 0x01, 0xFF, 0x00} + target(UPDATE_DOWNLOAD_ADDRESS, 0U), 0x31},
               {Bytes{0x31, 0x01, 0xFF, 0x00} + target(UPDATE_DOWNLOAD_ADDRESS, 1U << 20U), 0x31}});
    ASSERT_EQ(
        ecu.request(Bytes{0x31, 0x01, 0xFF, 0x00} + target(UPDATE_DOWNLOAD_ADDRESS, 1000U)).at(0),
        0x71U);
    expectAll(ecu, {{Bytes{0x34, 0x00, 0x44} + target(0x1234U, 1000U), 0x31},
                    {Bytes{0x34, 0x00, 0x44} + target(UPDATE_DOWNLOAD_ADDRESS, 50U), 0x31}});
}

// @verifies SWR-SEC-001
TEST(Validation, SeedGenerationFailureIsReportedNotIgnored)
{
    EcuBench ecu;
    ecu.enterProgramming();
    ecu.rngFails = true;
    EXPECT_EQ(ecu.request({0x27, 0x11}), nrc(0x27, 0x22));
    ecu.rngFails = false;
    EXPECT_EQ(ecu.request({0x27, 0x11}).at(0), 0x67U);
}

// @verifies SWR-SEC-001
TEST(Validation, AnAllZeroSeedIsNeverIssued)
{
    EcuBench ecu;
    ecu.enterProgramming();
    ecu.rngReturnsZeros = true; /* a broken entropy source must not signal "already unlocked" */
    const Bytes response = ecu.request({0x27, 0x11});
    ASSERT_EQ(response.size(), 18U);
    EXPECT_NE(Bytes(response.begin() + 2, response.end()), Bytes(16U, 0U));
    EXPECT_NE(ecu.request(Bytes{0x27, 0x12} + Bytes(16U, 0U)), (Bytes{0x67, 0x12}));
}

// @verifies SWR-TP-001
TEST(Validation, CanFdResponsesCarryTheSameContent)
{
    EcuBench ecu(CAN_FD_DLEN);
    const Bytes response = ecu.request({0x22, 0xF1, 0x90, 0xF1, 0x8C, 0xFD, 0x00});
    EXPECT_EQ(response.size(), 1U + 19U + 18U + 18U) << "VIN, serial and boot status";
    EXPECT_TRUE(ecu.sawFdResponse);
}

// @verifies SWR-PLT-001
TEST(Validation, PowerOnRefusesInvalidConfigurationAndBlankParts)
{
    bench::Flash blank;
    EcuBench probe;
    ecu_config_t config{};
    config.flash = blank.device();
    config.layout = blank.layout;
    config.can = {[](void *, const can_frame_t *) { return true; }, nullptr};
    config.tx_dl = CAN_CLASSIC_DLEN;
    ecu_t ecu{};
    EXPECT_EQ(ecu_power_on(&ecu, &config, 0U), AEGIS_ERR_CORRUPT) << "no provisioning data";

    config.layout.slot_size = 0U;
    EXPECT_EQ(ecu_power_on(&ecu, &config, 0U), AEGIS_ERR_PARAM);
    config.layout = blank.layout;
    config.layout.slot_size *= 4U; /* larger than the flash */
    EXPECT_EQ(ecu_power_on(&ecu, &config, 0U), AEGIS_ERR_PARAM);
    config.layout.slot_size = bench::kSlotSize + 1U; /* not a multiple of the sector size */
    EXPECT_EQ(ecu_power_on(&ecu, &config, 0U), AEGIS_ERR_PARAM);
    config.layout.slot_size = AEGIS_MAX_SLOT_SIZE + AEGIS_SECTOR_SIZE;
    EXPECT_EQ(ecu_power_on(&ecu, &config, 0U), AEGIS_ERR_PARAM);
    config.layout = blank.layout;
    config.tx_dl = 12U;
    EXPECT_EQ(ecu_power_on(&ecu, &config, 0U), AEGIS_ERR_PARAM);
}

// @verifies SWR-UPD-001 SWR-UPD-005
TEST(FlashFaults, ReadErrorsNeverCondemnAGoodImage)
{
    bench::Flash flash;
    bench::provision(flash);
    FaultyFlash faulty(flash);
    const auto publicKey = bench::oemKey().publicKey();

    nvm_t clean{};
    ASSERT_EQ(nvm_mount(&clean, faulty.device()), AEGIS_OK);
    const boot_ctx_t cleanBoot = {faulty.device(), &flash.layout, bench::kHwId, publicKey.data(),
                                  &clean};
    faulty.failReadNumber(-1);
    boot_decision_t decision{};
    ASSERT_EQ(boot_select(&cleanBoot, &decision), AEGIS_OK);
    const int readsPerBoot = faulty.reads();
    ASSERT_GE(readsPerBoot, 9) << "header and eight payload chunks";

    image_header_t header{};
    const image_policy_t policy = {bench::kHwId, publicKey.data(), 0U};
    for (int failing = 0; failing < readsPerBoot; ++failing) {
        nvm_t nvm{};
        ASSERT_EQ(nvm_mount(&nvm, faulty.device()), AEGIS_OK);
        const boot_ctx_t boot = {faulty.device(), &flash.layout, bench::kHwId, publicKey.data(),
                                 &nvm};
        faulty.failReadNumber(failing);
        const image_result_t verdict =
            image_verify(faulty.device(), AEGIS_SLOT_BASE_ADDR, bench::kSlotSize, &policy, &header);
        EXPECT_EQ(verdict, IMAGE_ERR_FLASH) << "verify, failing read " << failing;
        faulty.failReadNumber(failing);
        const aegis_status_t status = boot_select(&boot, &decision);
        faulty.clear();
        if (status != AEGIS_OK) {
            EXPECT_EQ(decision.slot, AEGIS_SLOT_NONE);
        }
        EXPECT_EQ(nvm.current.slot_state[AEGIS_SLOT_A], SLOT_CONFIRMED) << failing;
        EXPECT_EQ(nvm.current.dtc_status[DTC_MEMORY_INTEGRITY], 0U) << failing;
        ASSERT_EQ(boot_select(&boot, &decision), AEGIS_OK);
        EXPECT_EQ(decision.slot, AEGIS_SLOT_A) << failing;
    }
}

// @verifies SWR-UPD-007
TEST(FlashFaults, JournalDetectsSilentWriteCorruptionAndReadFailure)
{
    bench::Flash flash;
    FaultyFlash faulty(flash);
    nvm_t nvm{};
    ASSERT_EQ(nvm_mount(&nvm, faulty.device()), AEGIS_OK);
    boot_record_t record = nvm.current;
    record.min_security_version = 7U;

    faulty.corruptPrograms(true);
    EXPECT_EQ(nvm_commit(&nvm, &record), AEGIS_ERR_FLASH) << "read-back verification";
    EXPECT_EQ(nvm.current.min_security_version, 0U);
    faulty.failPrograms(true);
    EXPECT_EQ(nvm_commit(&nvm, &record), AEGIS_ERR_FLASH);
    faulty.clear();
    ASSERT_EQ(nvm_commit(&nvm, &record), AEGIS_OK) << "bad positions are skipped";

    faulty.failReadNumber(5);
    nvm_t again{};
    EXPECT_EQ(nvm_mount(&again, faulty.device()), AEGIS_ERR_FLASH);
    provisioning_t identity{};
    faulty.failReadNumber(0);
    EXPECT_EQ(provisioning_read(faulty.device(), &identity), AEGIS_ERR_FLASH);
    faulty.failReadNumber(0);
    EXPECT_EQ(provisioning_write(faulty.device(), &identity), AEGIS_ERR_FLASH);
}

// @verifies SWR-UPD-005
TEST(FlashFaults, UpdateReportsEveryFailingFlashOperation)
{
    bench::Flash flash;
    bench::provision(flash);
    FaultyFlash faulty(flash);
    const auto publicKey = bench::oemKey().publicKey();
    const Bytes image = bench::makeImage(ImageSpec{});

    nvm_t nvm{};
    ASSERT_EQ(nvm_mount(&nvm, faulty.device()), AEGIS_OK);
    const boot_ctx_t boot = {faulty.device(), &flash.layout, bench::kHwId, publicKey.data(), &nvm};
    update_t update{};
    update_init(&update, &boot);

    faulty.failPrograms(true);
    EXPECT_NE(update_erase_start(&update), AEGIS_OK) << "journal write fails";
    EXPECT_EQ(update.state, UPDATE_IDLE);
    faulty.clear();

    ASSERT_EQ(update_erase_start(&update), AEGIS_OK);
    faulty.failErases(true);
    EXPECT_EQ(update_erase_step(&update), AEGIS_ERR_FLASH);
    EXPECT_EQ(update_erase_step(&update), AEGIS_ERR_STATE) << "aborted";
    faulty.clear();

    ASSERT_EQ(update_erase_start(&update), AEGIS_OK);
    while (update_erase_step(&update) == AEGIS_PENDING) {
    }
    ASSERT_EQ(update_download_begin(&update, UPDATE_DOWNLOAD_ADDRESS,
                                    static_cast<uint32_t>(image.size())),
              AEGIS_OK);
    faulty.failPrograms(true);
    EXPECT_EQ(update_download_write(&update, image.data(), 64U), AEGIS_ERR_FLASH);
    faulty.clear();

    update_init(&update, &boot);
    ASSERT_EQ(update_erase_start(&update), AEGIS_OK);
    while (update_erase_step(&update) == AEGIS_PENDING) {
    }
    ASSERT_EQ(update_download_begin(&update, UPDATE_DOWNLOAD_ADDRESS,
                                    static_cast<uint32_t>(image.size())),
              AEGIS_OK);
    ASSERT_EQ(update_download_write(&update, image.data(), 13U), AEGIS_OK)
        << "leaves a partial phrase";
    ASSERT_EQ(update_download_write(&update, image.data() + 13,
                                    static_cast<uint32_t>(image.size()) - 13U),
              AEGIS_OK);
    ASSERT_EQ(update_download_finish(&update), AEGIS_OK);
    image_result_t result = update_verify_start(&update);
    ASSERT_EQ(result, IMAGE_PENDING);
    faulty.failPrograms(true);
    while (result == IMAGE_PENDING) {
        result = update_verify_step(&update);
    }
    EXPECT_EQ(result, IMAGE_ERR_FLASH) << "the verdict cannot be journaled";
    EXPECT_EQ(update.state, UPDATE_IDLE);
    faulty.clear();
}

// @verifies SWR-UPD-006
TEST(FlashFaults, ConfirmationNeedsAReadableImage)
{
    bench::Flash flash;
    bench::provision(flash);
    nvm_t nvm{};
    ASSERT_EQ(nvm_mount(&nvm, flash.device()), AEGIS_OK);
    const auto publicKey = bench::oemKey().publicKey();
    const boot_ctx_t boot = {flash.device(), &flash.layout, bench::kHwId, publicKey.data(), &nvm};
    boot_record_t record = nvm.current;
    record.trial_slot = AEGIS_SLOT_B; /* trial on a slot that holds no image */
    ASSERT_EQ(nvm_commit(&nvm, &record), AEGIS_OK);
    EXPECT_EQ(boot_confirm(&boot, AEGIS_SLOT_B), AEGIS_ERR_CORRUPT);
    EXPECT_EQ(boot_confirm(&boot, 2U), AEGIS_ERR_STATE);
}
