/**
 * @file bench.hpp
 * @brief Test bench: signed image factory, simulated flash and a whole ECU on an
 *        in-memory CAN bus driven by a fake clock. No sleeps, fully repeatable.
 */
#pragma once

#include <array>
#include <cstdint>
#include <deque>
#include <memory>
#include <vector>

#include <mbedtls/bignum.h>
#include <mbedtls/ecp.h>

#include "aegis/ecu.h"
#include "flash_sim.h"

namespace bench
{

using Bytes = std::vector<uint8_t>;

constexpr uint32_t kSlotSize = 16U * 1024U;
constexpr uint32_t kHwId = 0x00A10001U;
constexpr uint8_t kHealthy = 0U;
constexpr uint8_t kCrashOnStartup = 1U;

/** ECDSA P-256 pair standing in for the OEM signing backend. */
class SigningKey
{
  public:
    SigningKey();
    ~SigningKey();
    SigningKey(const SigningKey &) = delete;
    SigningKey &operator=(const SigningKey &) = delete;

    std::array<uint8_t, 65> publicKey() const;
    std::array<uint8_t, 64> sign(const uint8_t digest[32]) const;

  private:
    mutable mbedtls_ecp_group group_;
    mbedtls_mpi private_;
    mbedtls_ecp_point public_;
};

/** One key pair per test process; key generation is slow under sanitizers. */
const SigningKey &oemKey();

struct ImageSpec {
    uint32_t version = 0x010100U;
    uint32_t securityVersion = 2U;
    uint32_t hwId = kHwId;
    uint32_t payloadSize = 2048U;
    uint8_t behaviour = kHealthy;
};

Bytes makeImage(const ImageSpec &spec, const SigningKey &key = oemKey());

extern const std::array<uint8_t, 32> kEcuKey;

/** RAM backed flash with the production memory map. */
class Flash
{
  public:
    explicit Flash(uint32_t slotSize = kSlotSize);
    Flash(const Flash &) = delete;
    Flash &operator=(const Flash &) = delete;

    const flash_dev_t *device() const
    {
        return &sim.dev;
    }

    aegis_layout_t layout;
    std::vector<uint8_t> memory;
    flash_sim_t sim{};
};

/** Factory state: identity, factory image (v1.0.0, SV 1) in slot A, journal. */
void provision(Flash &flash, const ImageSpec &factory = {0x010000U, 1U});

class EcuBench
{
  public:
    EcuBench();
    explicit EcuBench(const Bytes &flashContents);
    explicit EcuBench(uint8_t transmitDataLength);

    /** Sends one request, runs until the bus is quiet, returns the final response. */
    Bytes request(const Bytes &pdu);
    /** Single frame on the functional identifier 0x7DF. */
    Bytes functional(const Bytes &pdu);
    /** Stops as soon as a response-pending (0x78) is seen. */
    Bytes requestUntilPending(const Bytes &pdu);
    void advance(uint64_t microseconds);
    void powerCycle();
    void injectFrame(const can_frame_t &frame);

    void enterProgramming();
    Bytes securityKey(const Bytes &seed) const;
    Bytes unlock();
    /** Fingerprint, erase, RequestDownload, TransferData, exit. Empty on success. */
    Bytes download(const Bytes &image, size_t blockData = 1024U);
    uint8_t checkMemory();
    uint8_t activate();
    void hardReset();
    Bytes bootStatus();
    uint32_t runningVersion();
    size_t countEvents(ecu_event_type_t type) const;

    Flash flash;
    std::unique_ptr<ecu_t> ecu;
    std::vector<ecu_event_t> events;
    std::vector<Bytes> responses; /**< Every response to the last request. */
    std::vector<can_frame_t> heartbeats;
    uint64_t now = 1000U;
    bool rngFails = false;
    bool rngReturnsZeros = false;
    bool sawFdResponse = false;

  private:
    void powerOn(uint8_t transmitDataLength = CAN_CLASSIC_DLEN);
    void pump(bool stopAtPending);
    Bytes finalResponse() const;
    static bool ecuSend(void *ctx, const can_frame_t *frame);
    static bool testerSend(void *ctx, const can_frame_t *frame);
    static bool rng(void *ctx, uint8_t *out, size_t length);
    static void onEvent(void *ctx, const ecu_event_t *event);

    std::deque<can_frame_t> toEcu_;
    std::deque<can_frame_t> fromEcu_;
    std::unique_ptr<isotp_link_t> tester_;
    uint32_t rngState_ = 0x2545F491U;
};

} // namespace bench
