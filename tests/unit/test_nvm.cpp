/** Power-fail behaviour of the two-sector boot journal. */
#include <gtest/gtest.h>

#include "aegis/nvm.h"
#include "bench.hpp"

namespace
{

nvm_t mounted(bench::Flash &flash)
{
    nvm_t nvm{};
    EXPECT_EQ(nvm_mount(&nvm, flash.device()), AEGIS_OK);
    return nvm;
}

aegis_status_t commitFloor(nvm_t &nvm, uint32_t value)
{
    boot_record_t record = nvm.current;
    record.min_security_version = value;
    return nvm_commit(&nvm, &record);
}

} // namespace

// @verifies SWR-UPD-007
TEST(Journal, BlankFlashYieldsDefaults)
{
    bench::Flash flash;
    const nvm_t nvm = mounted(flash);
    EXPECT_EQ(nvm.current.sequence, 0U);
    EXPECT_EQ(nvm.current.confirmed_slot, AEGIS_SLOT_NONE);
    EXPECT_EQ(nvm.current.trial_slot, AEGIS_SLOT_NONE);
}

// @verifies SWR-UPD-007
TEST(Journal, NewestRecordSurvivesRemountAndCompaction)
{
    bench::Flash flash;
    nvm_t nvm = mounted(flash);
    for (uint32_t i = 1U; i <= 300U; ++i) { /* more than three sectors worth */
        ASSERT_EQ(commitFloor(nvm, i), AEGIS_OK) << i;
    }
    const nvm_t again = mounted(flash);
    EXPECT_EQ(again.current.sequence, 300U);
    EXPECT_EQ(again.current.min_security_version, 300U);
}

// @verifies SWR-UPD-007 SWR-UPD-005
TEST(Journal, TornWriteAtAnyPhraseKeepsThePreviousRecord)
{
    for (int64_t phrase = 0; phrase < NVM_RECORD_SIZE / AEGIS_PHRASE_SIZE; ++phrase) {
        bench::Flash flash;
        nvm_t nvm = mounted(flash);
        ASSERT_EQ(commitFloor(nvm, 1U), AEGIS_OK);

        flash_sim_set_power_budget(&flash.sim, phrase);
        EXPECT_NE(commitFloor(nvm, 2U), AEGIS_OK);
        flash_sim_restore_power(&flash.sim);

        nvm_t after = mounted(flash);
        EXPECT_EQ(after.current.min_security_version, 1U) << "cut at phrase " << phrase;
        ASSERT_EQ(commitFloor(after, 3U), AEGIS_OK) << "torn position must be skipped";
        EXPECT_EQ(mounted(flash).current.min_security_version, 3U);
    }
}

// @verifies SWR-UPD-007 SWR-UPD-005
TEST(Journal, TornEraseDuringCompactionKeepsTheNewestRecord)
{
    for (const uint32_t commits : {NVM_RECORDS_PER_SECTOR, 2U * NVM_RECORDS_PER_SECTOR}) {
        bench::Flash flash;
        nvm_t nvm = mounted(flash);
        for (uint32_t i = 1U; i <= commits; ++i) {
            ASSERT_EQ(commitFloor(nvm, i), AEGIS_OK);
        }
        flash_sim_set_power_budget(&flash.sim, 0); /* the next commit starts with an erase */
        EXPECT_NE(commitFloor(nvm, commits + 1U), AEGIS_OK);
        flash_sim_restore_power(&flash.sim);

        nvm_t after = mounted(flash);
        EXPECT_EQ(after.current.min_security_version, commits);
        ASSERT_EQ(commitFloor(after, commits + 2U), AEGIS_OK);
        EXPECT_EQ(mounted(flash).current.min_security_version, commits + 2U);
    }
}

// @verifies SWR-UPD-007
TEST(Journal, CorruptedOrImpossibleRecordsAreIgnored)
{
    bench::Flash flash;
    nvm_t nvm = mounted(flash);
    ASSERT_EQ(commitFloor(nvm, 1U), AEGIS_OK);
    ASSERT_EQ(commitFloor(nvm, 2U), AEGIS_OK);
    flash.memory[AEGIS_JOURNAL_ADDR + NVM_RECORD_SIZE + 17U] ^= 0x04U; /* bit flip */
    EXPECT_EQ(mounted(flash).current.min_security_version, 1U);

    nvm_t valid = mounted(flash);
    boot_record_t record = valid.current;
    record.confirmed_slot = 7U; /* correct CRC, impossible content */
    ASSERT_EQ(nvm_commit(&valid, &record), AEGIS_OK);
    EXPECT_EQ(mounted(flash).current.min_security_version, 1U);
    EXPECT_EQ(mounted(flash).current.confirmed_slot, AEGIS_SLOT_NONE);
}
