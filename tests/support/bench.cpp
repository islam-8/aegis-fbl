#include "bench.hpp"

#include <algorithm>
#include <cstring>
#include <stdexcept>
#include <sys/random.h>

#include <mbedtls/ecdsa.h>

#include "aegis/byteorder.h"

namespace bench
{
namespace
{

void require(bool condition, const char *what)
{
    if (!condition) {
        throw std::runtime_error(what);
    }
}

int osRandom(void *, unsigned char *out, size_t length)
{
    return (getrandom(out, length, 0) == static_cast<ssize_t>(length)) ? 0 : -1;
}

Bytes concat(Bytes head, const Bytes &tail)
{
    head.insert(head.end(), tail.begin(), tail.end());
    return head;
}

Bytes be32(uint32_t value)
{
    Bytes out(4U);
    aegis_put_be32(out.data(), value);
    return out;
}

bool isPending(const Bytes &pdu)
{
    return pdu.size() == 3U && pdu[0] == 0x7FU && pdu[2] == UDS_NRC_RESPONSE_PENDING;
}

} // namespace

const std::array<uint8_t, 32> kEcuKey = {
    0x10, 0x32, 0x54, 0x76, 0x98, 0xBA, 0xDC, 0xFE, 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
    0xF0, 0xE1, 0xD2, 0xC3, 0xB4, 0xA5, 0x96, 0x87, 0x78, 0x69, 0x5A, 0x4B, 0x3C, 0x2D, 0x1E, 0x0F};

SigningKey::SigningKey()
{
    mbedtls_ecp_group_init(&group_);
    mbedtls_mpi_init(&private_);
    mbedtls_ecp_point_init(&public_);
    require(mbedtls_ecp_group_load(&group_, MBEDTLS_ECP_DP_SECP256R1) == 0 &&
                mbedtls_ecp_gen_keypair(&group_, &private_, &public_, osRandom, nullptr) == 0,
            "P-256 key generation failed");
}

SigningKey::~SigningKey()
{
    mbedtls_ecp_point_free(&public_);
    mbedtls_mpi_free(&private_);
    mbedtls_ecp_group_free(&group_);
}

std::array<uint8_t, 65> SigningKey::publicKey() const
{
    std::array<uint8_t, 65> out{};
    size_t length = 0U;
    require(mbedtls_ecp_point_write_binary(&group_, &public_, MBEDTLS_ECP_PF_UNCOMPRESSED, &length,
                                           out.data(), out.size()) == 0 &&
                length == out.size(),
            "public key export failed");
    return out;
}

std::array<uint8_t, 64> SigningKey::sign(const uint8_t digest[32]) const
{
    std::array<uint8_t, 64> out{};
    mbedtls_mpi r;
    mbedtls_mpi s;
    mbedtls_mpi_init(&r);
    mbedtls_mpi_init(&s);
    const bool ok =
        mbedtls_ecdsa_sign(&group_, &r, &s, &private_, digest, 32U, osRandom, nullptr) == 0 &&
        mbedtls_mpi_write_binary(&r, out.data(), 32U) == 0 &&
        mbedtls_mpi_write_binary(&s, out.data() + 32U, 32U) == 0;
    mbedtls_mpi_free(&r);
    mbedtls_mpi_free(&s);
    require(ok, "signing failed");
    return out;
}

const SigningKey &oemKey()
{
    static const SigningKey key;
    return key;
}

Bytes makeImage(const ImageSpec &spec, const SigningKey &key)
{
    require(spec.payloadSize >= 16U, "payload too small for the application descriptor");
    Bytes image(IMAGE_HEADER_SIZE + spec.payloadSize, 0U);
    uint8_t *payload = image.data() + IMAGE_HEADER_SIZE;
    for (uint32_t i = 16U; i < spec.payloadSize; ++i) {
        payload[i] = static_cast<uint8_t>((i * 31U) + spec.version);
    }
    std::memcpy(payload, "APPD", 4U);
    payload[4] = spec.behaviour;

    std::memcpy(image.data(), "AFBL", 4U);
    aegis_put_le16(&image[4], IMAGE_HEADER_VERSION);
    aegis_put_le16(&image[6], IMAGE_HEADER_SIZE);
    aegis_put_le32(&image[8], spec.hwId);
    aegis_put_le32(&image[12], spec.version);
    aegis_put_le32(&image[16], spec.securityVersion);
    aegis_put_le32(&image[20], spec.payloadSize);
    require(crypto_sha256(payload, spec.payloadSize, &image[32]), "hash failed");

    uint8_t digest[32];
    require(crypto_sha256(image.data(), IMAGE_SIGNED_SIZE, digest), "hash failed");
    const auto signature = key.sign(digest);
    std::copy(signature.begin(), signature.end(), image.begin() + IMAGE_SIGNED_SIZE);
    return image;
}

Flash::Flash(uint32_t slotSize) : layout{slotSize}, memory(aegis_flash_size(&layout), 0xFFU)
{
    flash_sim_init(&sim, memory.data(), static_cast<uint32_t>(memory.size()));
}

void provision(Flash &flash, const ImageSpec &factory)
{
    provisioning_t identity{};
    identity.hw_id = kHwId;
    std::memcpy(identity.serial, "AEGIS-SN-0001", 13U);
    std::memcpy(identity.vin, "AEGSFBL0000000001", AEGIS_VIN_LENGTH);
    const auto publicKey = oemKey().publicKey();
    std::copy(publicKey.begin(), publicKey.end(), identity.public_key);
    std::copy(kEcuKey.begin(), kEcuKey.end(), identity.sa_key);
    require(provisioning_write(flash.device(), &identity) == AEGIS_OK, "provisioning failed");

    Bytes image = makeImage(factory);
    image.resize((image.size() + 7U) / 8U * 8U, 0xFFU);
    require(flash.sim.dev.program(flash.sim.dev.ctx, aegis_slot_address(&flash.layout, 0U),
                                  image.data(), static_cast<uint32_t>(image.size())) == AEGIS_OK,
            "factory image programming failed");

    nvm_t nvm;
    require(nvm_mount(&nvm, flash.device()) == AEGIS_OK, "journal mount failed");
    boot_record_t record = nvm.current;
    record.confirmed_slot = AEGIS_SLOT_A;
    record.slot_state[AEGIS_SLOT_A] = SLOT_CONFIRMED;
    record.min_security_version = factory.securityVersion;
    require(nvm_commit(&nvm, &record) == AEGIS_OK, "journal write failed");
}

EcuBench::EcuBench()
{
    provision(flash);
    powerOn();
}

EcuBench::EcuBench(uint8_t transmitDataLength)
{
    provision(flash);
    powerOn(transmitDataLength);
}

EcuBench::EcuBench(const Bytes &flashContents)
{
    require(flashContents.size() == flash.memory.size(), "flash size mismatch");
    std::copy(flashContents.begin(), flashContents.end(), flash.memory.begin());
    powerOn();
}

bool EcuBench::ecuSend(void *ctx, const can_frame_t *frame)
{
    auto *self = static_cast<EcuBench *>(ctx);
    self->sawFdResponse = self->sawFdResponse || (frame->fd && frame->id == ECU_RESPONSE_ID);
    self->fromEcu_.push_back(*frame);
    return true;
}

bool EcuBench::testerSend(void *ctx, const can_frame_t *frame)
{
    static_cast<EcuBench *>(ctx)->toEcu_.push_back(*frame);
    return true;
}

bool EcuBench::rng(void *ctx, uint8_t *out, size_t length)
{
    auto *self = static_cast<EcuBench *>(ctx);
    if (self->rngFails) {
        return false;
    }
    if (self->rngReturnsZeros) {
        std::fill(out, out + length, uint8_t{0});
        return true;
    }
    for (size_t i = 0U; i < length; ++i) { /* xorshift32: repeatable, test only */
        self->rngState_ ^= self->rngState_ << 13U;
        self->rngState_ ^= self->rngState_ >> 17U;
        self->rngState_ ^= self->rngState_ << 5U;
        out[i] = static_cast<uint8_t>(self->rngState_);
    }
    return true;
}

void EcuBench::onEvent(void *ctx, const ecu_event_t *event)
{
    static_cast<EcuBench *>(ctx)->events.push_back(*event);
}

void EcuBench::powerOn(uint8_t transmitDataLength)
{
    ecu_config_t config{};
    config.flash = flash.device();
    config.layout = flash.layout;
    config.can = {&EcuBench::ecuSend, this};
    config.rng = &EcuBench::rng;
    config.rng_ctx = this;
    config.on_event = &EcuBench::onEvent;
    config.event_ctx = this;
    config.security_delay_us = ECU_DEFAULT_SECURITY_DELAY_US;
    config.tx_dl = transmitDataLength;

    ecu = std::make_unique<ecu_t>();
    require(ecu_power_on(ecu.get(), &config, now) == AEGIS_OK, "power on failed");

    tester_ = std::make_unique<isotp_link_t>();
    isotp_config_t link;
    isotp_default_config(&link, ECU_REQUEST_ID, ECU_RESPONSE_ID, 0x7FFU);
    const can_if_t can = {&EcuBench::testerSend, this};
    isotp_init(tester_.get(), &link, &can);
    pump(false);
}

void EcuBench::pump(bool stopAtPending)
{
    for (int iteration = 0; iteration < 200000; ++iteration) {
        while (!toEcu_.empty()) {
            const can_frame_t frame = toEcu_.front();
            toEcu_.pop_front();
            ecu_on_can_frame(ecu.get(), &frame, now);
        }
        ecu_poll(ecu.get(), now);

        bool sawPending = false;
        while (!fromEcu_.empty()) {
            const can_frame_t frame = fromEcu_.front();
            fromEcu_.pop_front();
            if (frame.id == ECU_HEARTBEAT_ID) {
                heartbeats.push_back(frame);
                continue;
            }
            isotp_on_frame(tester_.get(), &frame, now);
            const uint8_t *data = nullptr;
            size_t length = 0U;
            isotp_addressing_t addressing = ISOTP_PHYSICAL;
            if (isotp_receive(tester_.get(), &data, &length, &addressing)) {
                responses.emplace_back(data, data + length);
                sawPending = sawPending || isPending(responses.back());
            }
        }
        isotp_poll(tester_.get(), now);
        now += 100U;

        if (stopAtPending && sawPending) {
            return;
        }
        if (toEcu_.empty() && fromEcu_.empty() && !ecu_has_pending_work(ecu.get()) &&
            isotp_tx_idle(&ecu->isotp) && isotp_tx_idle(tester_.get())) {
            return;
        }
    }
    throw std::runtime_error("bus did not become idle: livelock");
}

Bytes EcuBench::finalResponse() const
{
    for (auto it = responses.rbegin(); it != responses.rend(); ++it) {
        if (!isPending(*it)) {
            return *it;
        }
    }
    return {};
}

Bytes EcuBench::request(const Bytes &pdu)
{
    responses.clear();
    require(isotp_send(tester_.get(), pdu.data(), pdu.size(), now), "tester link busy");
    pump(false);
    return finalResponse();
}

Bytes EcuBench::requestUntilPending(const Bytes &pdu)
{
    responses.clear();
    require(isotp_send(tester_.get(), pdu.data(), pdu.size(), now), "tester link busy");
    pump(true);
    return responses.empty() ? Bytes{} : responses.back();
}

Bytes EcuBench::functional(const Bytes &pdu)
{
    require(!pdu.empty() && pdu.size() <= 7U, "functional requests are single frames");
    can_frame_t frame{};
    frame.id = ECU_FUNCTIONAL_ID;
    frame.len = CAN_CLASSIC_DLEN;
    std::memset(frame.data, 0xCC, sizeof(frame.data));
    frame.data[0] = static_cast<uint8_t>(pdu.size());
    std::copy(pdu.begin(), pdu.end(), frame.data + 1);
    responses.clear();
    injectFrame(frame);
    return finalResponse();
}

void EcuBench::injectFrame(const can_frame_t &frame)
{
    toEcu_.push_back(frame);
    pump(false);
}

void EcuBench::advance(uint64_t microseconds)
{
    const uint64_t end = now + microseconds;
    while (now < end) {
        now += std::min<uint64_t>(10000U, end - now);
        pump(false);
    }
}

void EcuBench::powerCycle()
{
    toEcu_.clear();
    fromEcu_.clear();
    powerOn();
}

void EcuBench::enterProgramming()
{
    if (ecu->mode == ECU_MODE_APPLICATION) {
        request({0x10, 0x03});
        request({0x85, 0x02});
        request({0x28, 0x03, 0x01});
    }
    const Bytes response = request({0x10, 0x02});
    require(response.size() == 6U && response[0] == 0x50U, "programming session refused");
}

Bytes EcuBench::securityKey(const Bytes &seed) const
{
    Bytes message = concat({0x11}, seed);
    uint8_t mac[32];
    require(crypto_hmac_sha256(kEcuKey.data(), kEcuKey.size(), message.data(), message.size(), mac),
            "hmac failed");
    return Bytes(mac, mac + 16);
}

Bytes EcuBench::unlock()
{
    const Bytes seed = request({0x27, 0x11});
    if (seed.size() != 18U) {
        return seed;
    }
    return request(concat({0x27, 0x12}, securityKey(Bytes(seed.begin() + 2, seed.end()))));
}

Bytes EcuBench::download(const Bytes &image, size_t blockData)
{
    const Bytes fingerprint = {'T', 'E', 'S', 'T', 'E', 'R', '-', '0',
                               '0', '1', ' ', ' ', ' ', ' ', ' ', ' '};
    const Bytes target =
        concat(be32(UPDATE_DOWNLOAD_ADDRESS), be32(static_cast<uint32_t>(image.size())));
    for (const Bytes &pdu :
         {concat({0x2E, 0xF1, 0x84}, fingerprint), concat({0x31, 0x01, 0xFF, 0x00}, target),
          concat({0x34, 0x00, 0x44}, target)}) {
        const Bytes response = request(pdu);
        if (response.empty() || response[0] == 0x7FU) {
            return response;
        }
    }
    uint8_t counter = 1U;
    for (size_t offset = 0U; offset < image.size(); offset += blockData, ++counter) {
        const size_t length = std::min(blockData, image.size() - offset);
        Bytes block = {0x36, counter};
        block.insert(block.end(), image.begin() + static_cast<long>(offset),
                     image.begin() + static_cast<long>(offset + length));
        const Bytes response = request(block);
        if (response.size() != 2U || response[0] != 0x76U) {
            return response;
        }
    }
    const Bytes response = request({0x37});
    return (response == Bytes{0x77}) ? Bytes{} : response;
}

uint8_t EcuBench::checkMemory()
{
    const Bytes response = request({0x31, 0x01, 0x02, 0x02});
    return (response.size() == 5U && response[0] == 0x71U) ? response[4] : 0xEEU;
}

uint8_t EcuBench::activate()
{
    const Bytes response = request({0x31, 0x01, 0xFF, 0x01});
    return (response.size() == 5U && response[0] == 0x71U) ? response[4] : 0xEEU;
}

void EcuBench::hardReset()
{
    require(request({0x11, 0x01}) == Bytes{0x51, 0x01}, "reset refused");
    advance(1000U);
}

Bytes EcuBench::bootStatus()
{
    const Bytes response = request({0x22, 0xFD, 0x00});
    require(response.size() == 19U, "boot status unavailable");
    return Bytes(response.begin() + 3, response.end());
}

uint32_t EcuBench::runningVersion()
{
    return aegis_get_be32(&bootStatus()[12]);
}

size_t EcuBench::countEvents(ecu_event_type_t type) const
{
    return static_cast<size_t>(std::count_if(
        events.begin(), events.end(), [type](const ecu_event_t &e) { return e.type == type; }));
}

} // namespace bench
