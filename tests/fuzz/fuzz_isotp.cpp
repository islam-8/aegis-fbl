/**
 * libFuzzer target: arbitrary CAN traffic, timer ticks and transmissions fed
 * into one ISO-TP link.
 *
 * Besides raw frames the input can ask for a "stream": a first frame with any
 * declared length followed by hundreds of well-formed consecutive frames. That
 * reaches the deep reassembly states a short input could never build by hand.
 * Invariants on the link state are checked after every step, so a bound that is
 * violated is reported even when the write stays inside the link structure and
 * AddressSanitizer would stay silent.
 */
#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <cstring>

#include "aegis/byteorder.h"
#include "aegis/isotp.h"

namespace
{

bool discard(void *, const can_frame_t *)
{
    return true;
}

void checkInvariants(const isotp_link_t &link)
{
    const bool sane = link.rx_length <= ISOTP_MAX_PAYLOAD &&
                      link.rx_expected <= ISOTP_MAX_PAYLOAD &&
                      link.tx_length <= ISOTP_MAX_PAYLOAD && link.tx_offset <= link.tx_length &&
                      link.functional_length <= CAN_FD_DLEN &&
                      (link.rx_state == ISOTP_RX_IDLE || link.rx_length <= link.rx_expected);
    if (!sane) {
        std::abort();
    }
}

void drain(isotp_link_t &link)
{
    const uint8_t *message = nullptr;
    size_t length = 0U;
    isotp_addressing_t addressing = ISOTP_PHYSICAL;
    while (isotp_receive(&link, &message, &length, &addressing)) {
        volatile uint8_t sum = 0U; /* touch every byte so ASan sees overruns */
        for (size_t i = 0U; i < length; ++i) {
            sum = static_cast<uint8_t>(sum + message[i]);
        }
    }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static isotp_link_t link;
    static uint8_t payload[ISOTP_MAX_PAYLOAD + 16U];

    isotp_config_t config;
    isotp_default_config(&config, 0x7E8U, 0x7E0U, 0x7DFU);
    config.tx_dl = (size > 0U && (data[0] & 1U) != 0U) ? CAN_FD_DLEN : CAN_CLASSIC_DLEN;
    config.block_size = (size > 1U) ? static_cast<uint8_t>(data[1] & 0x0FU) : 0U;
    const can_if_t can = {discard, nullptr};
    isotp_init(&link, &config, &can);

    uint64_t now = 0U;
    size_t at = 2U;
    auto next = [&]() -> uint8_t { return (at < size) ? data[at++] : uint8_t{0}; };

    while (at < size) {
        const uint8_t op = next();
        switch (op % 5U) {
        case 0U:
        case 1U: {
            can_frame_t frame{};
            frame.id = ((op & 8U) != 0U) ? 0x7DFU : (((op & 16U) != 0U) ? 0x123U : 0x7E0U);
            frame.fd = (op & 32U) != 0U;
            const size_t length = next() % (CAN_FD_DLEN + 1U);
            frame.len = static_cast<uint8_t>(length);
            const size_t available = std::min(length, size - at);
            std::memcpy(frame.data, data + at, available);
            at += available;
            isotp_on_frame(&link, &frame, now);
            break;
        }
        case 2U:
            now += static_cast<uint64_t>(next()) * 20000U;
            isotp_poll(&link, now);
            break;
        case 3U: {
            const size_t length =
                ((static_cast<size_t>(next()) << 8U) | next()) % (ISOTP_MAX_PAYLOAD + 16U);
            (void)isotp_send(&link, payload, length, now);
            break;
        }
        default: { /* stream: declared length, then many consecutive frames */
            const bool fd = (op & 8U) != 0U;
            const uint32_t declared = ((static_cast<uint32_t>(next()) << 16U) |
                                       (static_cast<uint32_t>(next()) << 8U) | next()) %
                                      70000U;
            can_frame_t frame{};
            frame.id = 0x7E0U;
            frame.fd = fd;
            frame.len = fd ? CAN_FD_DLEN : CAN_CLASSIC_DLEN;
            if (declared > 4095U) {
                frame.data[0] = 0x10U;
                aegis_put_be32(&frame.data[2], declared);
            } else {
                frame.data[0] = static_cast<uint8_t>(0x10U | (declared >> 8U));
                frame.data[1] = static_cast<uint8_t>(declared & 0xFFU);
            }
            isotp_on_frame(&link, &frame, now);
            checkInvariants(link);
            const uint32_t frames = static_cast<uint32_t>(next()) * 8U;
            const uint8_t fill = next();
            const uint8_t damage = next(); /* every n-th sequence number is wrong */
            uint8_t sn = 1U;
            for (uint32_t i = 0U; i < frames; ++i) {
                std::memset(frame.data, fill, sizeof(frame.data));
                const bool wrong = damage != 0U && (i % damage) == damage - 1U;
                frame.data[0] = static_cast<uint8_t>(0x20U | ((sn + (wrong ? 1U : 0U)) & 0x0FU));
                isotp_on_frame(&link, &frame, now);
                checkInvariants(link);
                sn = static_cast<uint8_t>((sn + 1U) & 0x0FU);
            }
            break;
        }
        }
        checkInvariants(link);
        drain(link);
    }
    return 0;
}
