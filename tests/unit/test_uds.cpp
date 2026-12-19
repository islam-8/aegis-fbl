/** Diagnostic behaviour of the whole ECU over ISO-TP on a simulated bus. */
#include <algorithm>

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

Bytes block(uint8_t counter, size_t length, uint8_t fill = 0x00U)
{
    Bytes pdu(length + 2U, fill);
    pdu[0] = 0x36U;
    pdu[1] = counter;
    return pdu;
}

Bytes downloadTarget(uint32_t size)
{
    Bytes out(8U);
    aegis_put_be32(out.data(), UPDATE_DOWNLOAD_ADDRESS);
    aegis_put_be32(out.data() + 4, size);
    return out;
}

Bytes operator+(Bytes head, const Bytes &tail)
{
    head.insert(head.end(), tail.begin(), tail.end());
    return head;
}

/* Unlocked programming session with the fingerprint written and slot erased. */
void prepareDownload(EcuBench &ecu, uint32_t size)
{
    ecu.enterProgramming();
    ASSERT_EQ(ecu.unlock(), (Bytes{0x67, 0x12}));
    ASSERT_EQ(ecu.request(Bytes{0x2E, 0xF1, 0x84} + Bytes(16U, 0x41U)), (Bytes{0x6E, 0xF1, 0x84}));
    ASSERT_EQ(ecu.request(Bytes{0x31, 0x01, 0xFF, 0x00} + downloadTarget(size)),
              (Bytes{0x71, 0x01, 0xFF, 0x00, 0x00}));
    ASSERT_EQ(ecu.request(Bytes{0x34, 0x00, 0x44} + downloadTarget(size)),
              (Bytes{0x74, 0x20, 0x04, 0x02}));
}

Bytes programmingDtcs(EcuBench &ecu)
{
    return ecu.request({0x19, 0x02, 0x09});
}

} // namespace

// @verifies SWR-DIA-001
TEST(Uds, NegativeResponsePrecedence)
{
    EcuBench ecu;
    EXPECT_EQ(ecu.request({0xBA}), nrc(0xBA, 0x11));
    EXPECT_EQ(ecu.request({0x27, 0x11}), nrc(0x27, 0x7F)) << "not in default session";
    EXPECT_EQ(ecu.request({0x10}), nrc(0x10, 0x13));
    EXPECT_EQ(ecu.request({0x10, 0x05}), nrc(0x10, 0x12));
    EXPECT_EQ(ecu.request({0x3E, 0x01}), nrc(0x3E, 0x12));
    EXPECT_EQ(ecu.request({0x22, 0xF1}), nrc(0x22, 0x13));
    EXPECT_EQ(ecu.request({0x22, 0xF1, 0x90, 0x00}), nrc(0x22, 0x13));
    EXPECT_EQ(ecu.request({0x22, 0x12, 0x34}), nrc(0x22, 0x31));
    EXPECT_EQ(ecu.request({0x11, 0x02}), nrc(0x11, 0x12));
    ecu.enterProgramming();
    EXPECT_EQ(ecu.request({0x31, 0x01, 0xFF, 0x00}), nrc(0x31, 0x33)) << "security before length";
}

// @verifies SWR-DIA-002
TEST(Uds, SuppressPositiveResponseBit)
{
    EcuBench ecu;
    EXPECT_EQ(ecu.request({0x3E, 0x80}), Bytes{});
    EXPECT_EQ(ecu.request({0x3E, 0x00}), (Bytes{0x7E, 0x00}));
    EXPECT_EQ(ecu.request({0x10, 0x81}), Bytes{});
    EXPECT_EQ(ecu.request({0x10, 0x01}), (Bytes{0x50, 0x01, 0x00, 0x32, 0x01, 0xF4}));
}

// @verifies SWR-DIA-002
TEST(Uds, FunctionalRequestsStaySilentForUnsupportedContent)
{
    EcuBench ecu;
    EXPECT_EQ(ecu.functional({0xBA}), Bytes{});
    EXPECT_EQ(ecu.functional({0x27, 0x11}), Bytes{});
    EXPECT_EQ(ecu.functional({0x22, 0x12, 0x34}), Bytes{});
    EXPECT_EQ(ecu.functional({0x10, 0x05}), Bytes{});
    EXPECT_EQ(ecu.functional({0x3E, 0x00}), (Bytes{0x7E, 0x00}));
    EXPECT_EQ(ecu.functional({0x10}), nrc(0x10, 0x13)) << "length errors are still reported";
}

TEST(Uds, ReadsIdentificationData)
{
    EcuBench ecu;
    const Bytes vin = ecu.request({0x22, 0xF1, 0x90});
    EXPECT_EQ(Bytes(vin.begin() + 3, vin.end()), (Bytes{'A', 'E', 'G', 'S', 'F', 'B', 'L', '0', '0',
                                                        '0', '0', '0', '0', '0', '0', '0', '1'}));
    const Bytes many = ecu.request({0x22, 0xF1, 0x81, 0xF1, 0x86});
    EXPECT_EQ(many, (Bytes{0x62, 0xF1, 0x81, 0x00, 0x01, 0x00, 0x00, 0xF1, 0x86, 0x01}));
    EXPECT_EQ(ecu.request({0x22, 0xF1, 0x8C}).size(), 19U);
    EXPECT_EQ(ecu.request({0x22, 0xF1, 0x80}).size(), 3U + sizeof(ECU_BOOT_SOFTWARE_ID) - 1U);
}

// @verifies SWR-DIA-005 SWR-DIA-004
TEST(Uds, ProgrammingSessionRebootsIntoTheBootloader)
{
    EcuBench ecu;
    EXPECT_EQ(ecu.request({0x10, 0x02}), nrc(0x10, 0x7E)) << "extended session comes first";
    ASSERT_EQ(ecu.request({0x10, 0x03}).at(0), 0x50U);
    const Bytes response = ecu.request({0x10, 0x02});
    EXPECT_EQ(response, (Bytes{0x50, 0x02, 0x00, 0x32, 0x01, 0xF4}));
    ASSERT_EQ(ecu.responses.front(), nrc(0x10, 0x78));
    EXPECT_EQ(ecu.ecu->mode, ECU_MODE_BOOTLOADER);
    EXPECT_EQ(ecu.countEvents(ECU_EVENT_RESET), 1U);
}

// @verifies SWR-SEC-001
TEST(Security, SeedKeyUnlocksAndZeroSeedFollows)
{
    EcuBench ecu;
    ecu.enterProgramming();
    EXPECT_EQ(ecu.request(Bytes{0x27, 0x12} + Bytes(16U, 0U)), nrc(0x27, 0x24));
    EXPECT_EQ(ecu.unlock(), (Bytes{0x67, 0x12}));
    EXPECT_EQ(ecu.request({0x27, 0x11}), (Bytes{0x67, 0x11} + Bytes(16U, 0U)));
}

// @verifies SWR-SEC-001
TEST(Security, SeedsAreSingleUseAndFresh)
{
    EcuBench ecu;
    ecu.enterProgramming();
    const Bytes first = ecu.request({0x27, 0x11});
    EXPECT_EQ(ecu.request(Bytes{0x27, 0x12} + Bytes(16U, 0U)), nrc(0x27, 0x35));
    const Bytes key = ecu.securityKey(Bytes(first.begin() + 2, first.end()));
    EXPECT_EQ(ecu.request(Bytes{0x27, 0x12} + key), nrc(0x27, 0x24)) << "seed already used";
    const Bytes second = ecu.request({0x27, 0x11});
    EXPECT_NE(first, second);
}

// @verifies SWR-SEC-002 SWR-DIA-007
TEST(Security, LockoutSurvivesAPowerCycle)
{
    EcuBench ecu;
    ecu.enterProgramming();
    for (const uint8_t expected : {0x35, 0x35, 0x36}) {
        ASSERT_EQ(ecu.request({0x27, 0x11}).at(0), 0x67U);
        EXPECT_EQ(ecu.request(Bytes{0x27, 0x12} + Bytes(16U, 0U)), nrc(0x27, expected));
    }
    EXPECT_EQ(ecu.request({0x27, 0x11}), nrc(0x27, 0x37));
    EXPECT_EQ(programmingDtcs(ecu), (Bytes{0x59, 0x02, 0x09, 0x1F, 0x02, 0x00, 0x09}));

    ecu.powerCycle();
    ecu.enterProgramming();
    EXPECT_EQ(ecu.request({0x27, 0x11}), nrc(0x27, 0x37)) << "delay restarts after power on";

    for (int i = 0; i < 6; ++i) { /* 12 s, keeping the session alive */
        ecu.advance(2000000U);
        ecu.functional({0x3E, 0x80});
    }
    ASSERT_EQ(ecu.request({0x27, 0x11}).at(0), 0x67U);
    EXPECT_EQ(ecu.request(Bytes{0x27, 0x12} + Bytes(16U, 0U)), nrc(0x27, 0x36))
        << "only one attempt per expired delay";
}

// @verifies SWR-SEC-002
TEST(Security, NoGuessIsEvaluatedUnlessTheAttemptIsFirstStored)
{
    EcuBench ecu;
    ecu.enterProgramming();
    /* Wrong key while the counter cannot be written: no "invalid key" oracle. */
    ASSERT_EQ(ecu.request({0x27, 0x11}).at(0), 0x67U);
    flash_sim_set_power_budget(&ecu.flash.sim, 0);
    EXPECT_EQ(ecu.request(Bytes{0x27, 0x12} + Bytes(16U, 0U)), nrc(0x27, 0x22));
    flash_sim_restore_power(&ecu.flash.sim);

    /* The right key is not judged either. */
    const Bytes seed = ecu.request({0x27, 0x11});
    const Bytes key = ecu.securityKey(Bytes(seed.begin() + 2, seed.end()));
    flash_sim_set_power_budget(&ecu.flash.sim, 0);
    EXPECT_EQ(ecu.request(Bytes{0x27, 0x12} + key), nrc(0x27, 0x22));
    EXPECT_FALSE(ecu.ecu->secacc.unlocked);
}

// @verifies SWR-SEC-001
TEST(Security, ProgrammingServicesRequireSecurityAccess)
{
    EcuBench ecu;
    ecu.enterProgramming();
    for (const Bytes &pdu : {Bytes{0x2E, 0xF1, 0x84, 0x00}, Bytes{0x31, 0x01, 0xFF, 0x00},
                             Bytes{0x34, 0x00, 0x44}, Bytes{0x36, 0x01}, Bytes{0x37}}) {
        EXPECT_EQ(ecu.request(pdu), nrc(pdu[0], 0x33));
    }
}

// @verifies SWR-DIA-005
TEST(Uds, ProgrammingOrderIsEnforced)
{
    EcuBench ecu;
    ecu.enterProgramming();
    ASSERT_EQ(ecu.unlock(), (Bytes{0x67, 0x12}));
    EXPECT_EQ(ecu.request(Bytes{0x31, 0x01, 0xFF, 0x00} + downloadTarget(1000U)), nrc(0x31, 0x22))
        << "fingerprint first";
    EXPECT_EQ(ecu.request(Bytes{0x34, 0x00, 0x44} + downloadTarget(1000U)), nrc(0x34, 0x70))
        << "erase first";
    EXPECT_EQ(ecu.request(block(1U, 8U)), nrc(0x36, 0x24));
    EXPECT_EQ(ecu.request({0x37}), nrc(0x37, 0x24));
    EXPECT_EQ(ecu.request({0x31, 0x01, 0x02, 0x02}), nrc(0x31, 0x24));
    EXPECT_EQ(ecu.request({0x31, 0x01, 0xFF, 0x01}), nrc(0x31, 0x22));
    EXPECT_EQ(ecu.request({0x31, 0x01, 0x12, 0x34}), nrc(0x31, 0x31));
    EXPECT_EQ(ecu.request({0x31, 0x02, 0xFF, 0x00}), nrc(0x31, 0x12));
    EXPECT_EQ(ecu.request(Bytes{0x34, 0x11, 0x44} + downloadTarget(1000U)), nrc(0x34, 0x31));
}

// @verifies SWR-UPD-001 SWR-DIA-004 SWR-UPD-006
TEST(Update, FullProgrammingSequenceInstallsAndConfirms)
{
    EcuBench ecu;
    ecu.enterProgramming();
    ASSERT_EQ(ecu.unlock(), (Bytes{0x67, 0x12}));
    ASSERT_EQ(ecu.download(bench::makeImage(ImageSpec{})), Bytes{});
    ASSERT_EQ(ecu.checkMemory(), IMAGE_OK);
    EXPECT_EQ(ecu.responses.front(), nrc(0x31, 0x78)) << "verification is announced as pending";
    ASSERT_EQ(ecu.activate(), IMAGE_OK);
    ecu.hardReset();

    EXPECT_EQ(ecu.ecu->mode, ECU_MODE_APPLICATION);
    Bytes status = ecu.bootStatus();
    EXPECT_EQ(status[1], AEGIS_SLOT_B);
    EXPECT_EQ(status[3], AEGIS_SLOT_B) << "trial until the self-test passes";
    ecu.advance(400000U);
    status = ecu.bootStatus();
    EXPECT_EQ(status[2], AEGIS_SLOT_B);
    EXPECT_EQ(status[3], AEGIS_SLOT_NONE);
    EXPECT_EQ(aegis_get_be32(&status[8]), 2U);
    EXPECT_EQ(ecu.runningVersion(), 0x010100U);
    EXPECT_EQ(ecu.countEvents(ECU_EVENT_CONFIRMED), 1U);
}

// @verifies SWR-DIA-006
TEST(Update, BlockCounterWrapsAndRepeatedBlocksAreWrittenOnce)
{
    EcuBench ecu;
    ImageSpec spec;
    spec.payloadSize = 12000U;
    const Bytes image = bench::makeImage(spec);
    prepareDownload(ecu, static_cast<uint32_t>(image.size()));

    uint8_t counter = 1U;
    for (size_t at = 0U; at < image.size(); at += 32U, ++counter) {
        const size_t length = std::min<size_t>(32U, image.size() - at);
        Bytes pdu = {0x36U, counter};
        pdu.insert(pdu.end(), image.begin() + at, image.begin() + at + length);
        ASSERT_EQ(ecu.request(pdu), (Bytes{0x76, counter})) << at;
        if (at == 160U || at == 255U * 32U) { /* lost response: tester repeats */
            ASSERT_EQ(ecu.request(pdu), (Bytes{0x76, counter}));
        }
    }
    ASSERT_EQ(ecu.request({0x37}), Bytes{0x77});
    EXPECT_EQ(ecu.checkMemory(), IMAGE_OK);
}

// @verifies SWR-DIA-006
TEST(Update, WrongCounterAndOverrunAreRejected)
{
    EcuBench ecu;
    prepareDownload(ecu, 200U);
    EXPECT_EQ(ecu.request(block(2U, 16U)), nrc(0x36, 0x73));
    EXPECT_EQ(ecu.request(block(0U, 16U)), nrc(0x36, 0x73)) << "nothing to repeat yet";
    EXPECT_EQ(ecu.request(block(1U, 16U)), (Bytes{0x76, 0x01}));
    EXPECT_EQ(ecu.request(block(2U, 1024U)), nrc(0x36, 0x71));
    EXPECT_EQ(ecu.request(block(2U, 1025U)), nrc(0x36, 0x13));
}

// @verifies SWR-DIA-004
TEST(Uds, BusyWhileErasingButKeepAliveIsAccepted)
{
    EcuBench ecu;
    ecu.enterProgramming();
    ASSERT_EQ(ecu.unlock(), (Bytes{0x67, 0x12}));
    ASSERT_EQ(ecu.request(Bytes{0x2E, 0xF1, 0x84} + Bytes(16U, 0x41U)).at(0), 0x6EU);
    ASSERT_EQ(ecu.requestUntilPending(Bytes{0x31, 0x01, 0xFF, 0x00} + downloadTarget(4096U)),
              nrc(0x31, 0x78));
    const Bytes done = ecu.request({0x22, 0xF1, 0x90});
    EXPECT_EQ(ecu.responses.front(), nrc(0x22, 0x21));
    EXPECT_EQ(done, (Bytes{0x71, 0x01, 0xFF, 0x00, 0x00}));
}

// @verifies SWR-DIA-003
TEST(Sessions, S3TimeoutLeavesTheBootloader)
{
    EcuBench ecu;
    ecu.enterProgramming();
    ecu.advance(5200000U);
    EXPECT_EQ(ecu.countEvents(ECU_EVENT_SESSION_TIMEOUT), 1U);
    EXPECT_EQ(ecu.ecu->mode, ECU_MODE_APPLICATION);
    EXPECT_EQ(ecu.request({0x22, 0xF1, 0x86}), (Bytes{0x62, 0xF1, 0x86, 0x01}));
}

// @verifies SWR-DIA-003
TEST(Sessions, TesterPresentKeepsTheSessionAlive)
{
    EcuBench ecu;
    ASSERT_EQ(ecu.request({0x10, 0x03}).at(0), 0x50U);
    for (int i = 0; i < 4; ++i) {
        ecu.advance(3000000U);
        ecu.functional({0x3E, 0x80});
    }
    EXPECT_EQ(ecu.request({0x22, 0xF1, 0x86}), (Bytes{0x62, 0xF1, 0x86, 0x03}));
    ecu.advance(5200000U);
    EXPECT_EQ(ecu.request({0x22, 0xF1, 0x86}), (Bytes{0x62, 0xF1, 0x86, 0x01}));
    EXPECT_EQ(ecu.countEvents(ECU_EVENT_RESET), 0U) << "the application does not reset";
}

// @verifies SWR-DIA-007
TEST(Dtc, ControlDtcSettingGatesRecording)
{
    EcuBench ecu;
    Bytes tampered = bench::makeImage(ImageSpec{});
    tampered.back() ^= 0x01U;

    ecu.enterProgramming();
    ASSERT_EQ(ecu.request({0x85, 0x02}), (Bytes{0xC5, 0x02}));
    ASSERT_EQ(ecu.unlock(), (Bytes{0x67, 0x12}));
    ASSERT_EQ(ecu.download(tampered), Bytes{});
    ASSERT_EQ(ecu.checkMemory(), IMAGE_ERR_DIGEST);
    EXPECT_EQ(programmingDtcs(ecu), (Bytes{0x59, 0x02, 0x09}));

    ASSERT_EQ(ecu.request({0x85, 0x01}), (Bytes{0xC5, 0x01}));
    ASSERT_EQ(ecu.download(tampered), Bytes{});
    ASSERT_EQ(ecu.checkMemory(), IMAGE_ERR_DIGEST);
    EXPECT_EQ(programmingDtcs(ecu), (Bytes{0x59, 0x02, 0x09, 0x06, 0x02, 0x00, 0x09}));
}

// @verifies SWR-DIA-007
TEST(Dtc, AreCountedAndCleared)
{
    EcuBench ecu;
    Bytes tampered = bench::makeImage(ImageSpec{});
    tampered.back() ^= 0x01U;
    ecu.enterProgramming();
    ASSERT_EQ(ecu.unlock(), (Bytes{0x67, 0x12}));
    ASSERT_EQ(ecu.download(tampered), Bytes{});
    ASSERT_EQ(ecu.checkMemory(), IMAGE_ERR_DIGEST);
    EXPECT_EQ(ecu.request({0x19, 0x01, 0x09}), (Bytes{0x59, 0x01, 0x09, 0x01, 0x00, 0x01}));

    ASSERT_EQ(ecu.request({0x10, 0x01}).at(0), 0x50U); /* leaves the bootloader */
    ecu.advance(1000U);
    ASSERT_EQ(ecu.ecu->mode, ECU_MODE_APPLICATION);
    EXPECT_EQ(ecu.request({0x14, 0x00, 0x00, 0x01}), nrc(0x14, 0x31));
    EXPECT_EQ(ecu.request({0x14, 0xFF, 0xFF, 0xFF}), Bytes{0x54});
    EXPECT_EQ(ecu.request({0x19, 0x01, 0x09}), (Bytes{0x59, 0x01, 0x09, 0x01, 0x00, 0x00}));
}

// @verifies SWR-DIA-008
TEST(Communication, ControlSilencesTheHeartbeat)
{
    EcuBench ecu;
    ecu.advance(500000U);
    EXPECT_GE(ecu.heartbeats.size(), 4U);
    ASSERT_EQ(ecu.request({0x10, 0x03}).at(0), 0x50U);
    ASSERT_EQ(ecu.request({0x28, 0x03, 0x01}), (Bytes{0x68, 0x03}));
    ecu.heartbeats.clear();
    ecu.advance(500000U);
    EXPECT_TRUE(ecu.heartbeats.empty());
    ecu.advance(5000000U); /* S3 restores normal communication */
    EXPECT_FALSE(ecu.heartbeats.empty());
    EXPECT_EQ(ecu.request({0x28, 0x03, 0x01}), nrc(0x28, 0x7F));
}

// @verifies SWR-UPD-006 SWR-DIA-007
TEST(Update, CrashingImageIsRolledBack)
{
    EcuBench ecu;
    ImageSpec crashing;
    crashing.version = 0x010200U;
    crashing.behaviour = bench::kCrashOnStartup;
    ecu.enterProgramming();
    ASSERT_EQ(ecu.unlock(), (Bytes{0x67, 0x12}));
    ASSERT_EQ(ecu.download(bench::makeImage(crashing)), Bytes{});
    ASSERT_EQ(ecu.checkMemory(), IMAGE_OK) << "correctly signed, but it does not work";
    ASSERT_EQ(ecu.activate(), IMAGE_OK);
    ecu.hardReset();

    EXPECT_EQ(ecu.countEvents(ECU_EVENT_APP_CRASH), BOOT_TRIAL_ATTEMPTS);
    EXPECT_EQ(ecu.countEvents(ECU_EVENT_ROLLBACK), 1U);
    EXPECT_EQ(ecu.ecu->mode, ECU_MODE_APPLICATION);
    EXPECT_EQ(ecu.runningVersion(), 0x010000U);
    EXPECT_EQ(programmingDtcs(ecu), (Bytes{0x59, 0x02, 0x09, 0x1F, 0x01, 0x00, 0x09}));
}

// @verifies SWR-UPD-008
TEST(Update, UnbootableEcuAcceptsReprogramming)
{
    EcuBench ecu;
    ecu.flash.memory[aegis_slot_address(&ecu.flash.layout, 0U) + 500U] ^= 0x01U;
    ecu.powerCycle();
    ASSERT_EQ(ecu.ecu->mode, ECU_MODE_BOOTLOADER);
    EXPECT_EQ(ecu.runningVersion(), 0U);
    ecu.enterProgramming(); /* allowed directly from the default session */
    ASSERT_EQ(ecu.unlock(), (Bytes{0x67, 0x12}));
    ASSERT_EQ(ecu.download(bench::makeImage(ImageSpec{})), Bytes{});
    ASSERT_EQ(ecu.checkMemory(), IMAGE_OK);
    ASSERT_EQ(ecu.activate(), IMAGE_OK);
    ecu.hardReset();
    ecu.advance(400000U);
    EXPECT_EQ(ecu.ecu->mode, ECU_MODE_APPLICATION);
    EXPECT_EQ(ecu.runningVersion(), 0x010100U);
}
