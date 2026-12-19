/**
 * Exhaustive power-loss injection: the update is repeated once per flash
 * operation, with power removed (and the operation torn) at exactly that point.
 */
#include <algorithm>
#include <cstdio>
#include <vector>

#include <gtest/gtest.h>

#include "bench.hpp"

using bench::Bytes;

namespace
{

constexpr uint32_t kFactoryVersion = 0x010000U;
constexpr uint32_t kUpdateVersion = 0x010100U;

/* The update exactly as the diagnostic services drive it, then boot and confirm. */
bool updateAndConfirm(bench::Flash &flash, const Bytes &image)
{
    const auto publicKey = bench::oemKey().publicKey();
    nvm_t nvm{};
    if (nvm_mount(&nvm, flash.device()) != AEGIS_OK) {
        return false;
    }
    const boot_ctx_t boot = {flash.device(), &flash.layout, bench::kHwId, publicKey.data(), &nvm};
    update_t update{};
    update_init(&update, &boot);
    if (update_erase_start(&update) != AEGIS_OK) {
        return false;
    }
    aegis_status_t status = AEGIS_PENDING;
    while (status == AEGIS_PENDING) {
        status = update_erase_step(&update);
    }
    if (status != AEGIS_OK ||
        update_download_begin(&update, UPDATE_DOWNLOAD_ADDRESS,
                              static_cast<uint32_t>(image.size())) != AEGIS_OK) {
        return false;
    }
    for (size_t at = 0U; at < image.size(); at += 512U) {
        const auto length = static_cast<uint32_t>(std::min<size_t>(512U, image.size() - at));
        if (update_download_write(&update, image.data() + at, length) != AEGIS_OK) {
            return false;
        }
    }
    if (update_download_finish(&update) != AEGIS_OK) {
        return false;
    }
    image_result_t result = update_verify_start(&update);
    while (result == IMAGE_PENDING) {
        result = update_verify_step(&update);
    }
    boot_decision_t decision{};
    if (result != IMAGE_OK || update_activate(&update) != IMAGE_OK ||
        boot_select(&boot, &decision) != AEGIS_OK || decision.slot == AEGIS_SLOT_NONE) {
        return false;
    }
    return boot_confirm(&boot, decision.slot) == AEGIS_OK;
}

/* Power returns: boot, and let a healthy application confirm a pending trial. */
boot_decision_t reboot(bench::Flash &flash)
{
    const auto publicKey = bench::oemKey().publicKey();
    nvm_t nvm{};
    boot_decision_t decision{};
    decision.slot = AEGIS_SLOT_NONE;
    if (nvm_mount(&nvm, flash.device()) != AEGIS_OK) {
        return decision;
    }
    const boot_ctx_t boot = {flash.device(), &flash.layout, bench::kHwId, publicKey.data(), &nvm};
    if (boot_select(&boot, &decision) == AEGIS_OK && decision.reason == BOOT_REASON_TRIAL) {
        EXPECT_EQ(boot_confirm(&boot, decision.slot), AEGIS_OK);
    }
    return decision;
}

/* Extra journal records, to move sector compaction to a chosen step. */
void prefillJournal(bench::Flash &flash, uint32_t records)
{
    nvm_t nvm{};
    ASSERT_EQ(nvm_mount(&nvm, flash.device()), AEGIS_OK);
    for (uint32_t i = 0U; i < records; ++i) {
        const boot_record_t copy = nvm.current;
        ASSERT_EQ(nvm_commit(&nvm, &copy), AEGIS_OK);
    }
}

} // namespace

class PowerFail : public ::testing::TestWithParam<uint32_t>
{
};

// @verifies SWR-UPD-005 SWR-UPD-007
TEST_P(PowerFail, EveryCutPointLeavesABootableVerifiedImage)
{
    bench::Flash golden;
    bench::provision(golden);
    prefillJournal(golden, GetParam());
    const Bytes image = bench::makeImage(bench::ImageSpec{});

    uint32_t cuts = 0U;
    uint32_t cameBackOld = 0U;
    uint32_t cameBackNew = 0U;
    for (int64_t budget = 0;; ++budget) {
        bench::Flash flash;
        std::copy(golden.memory.begin(), golden.memory.end(), flash.memory.begin());
        flash_sim_set_power_budget(&flash.sim, budget);

        const bool completed = updateAndConfirm(flash, image);
        if (!flash.sim.power_lost) {
            ASSERT_TRUE(completed) << "failed without a power cut at budget " << budget;
            break;
        }
        ++cuts;
        flash_sim_restore_power(&flash.sim);

        const boot_decision_t after = reboot(flash);
        ASSERT_NE(after.slot, AEGIS_SLOT_NONE) << "BRICKED at operation " << budget;
        ASSERT_TRUE(after.sw_version == kFactoryVersion || after.sw_version == kUpdateVersion);
        cameBackOld += (after.sw_version == kFactoryVersion) ? 1U : 0U;
        cameBackNew += (after.sw_version == kUpdateVersion) ? 1U : 0U;

        ASSERT_TRUE(updateAndConfirm(flash, image)) << "retry failed after cut " << budget;
        ASSERT_EQ(reboot(flash).sw_version, kUpdateVersion) << budget;
    }
    std::printf("[ power-fail ] journal prefill %2u: %u cut points, rebooted old=%u new=%u, "
                "bricked=0\n",
                GetParam(), cuts, cameBackOld, cameBackNew);
    EXPECT_GT(cuts, 280U);
}

/* 0: no compaction; 82: compaction at activation (the commit point);
 * 84: compaction at the first journal write of the update. */
INSTANTIATE_TEST_SUITE_P(JournalPositions, PowerFail, ::testing::Values(0U, 82U, 84U));
