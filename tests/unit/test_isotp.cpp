/** ISO 15765-2 behaviour between two links on an in-memory wire. */
#include <algorithm>
#include <deque>
#include <initializer_list>
#include <vector>

#include <gtest/gtest.h>

#include "aegis/isotp.h"

namespace
{

using Bytes = std::vector<uint8_t>;

Bytes pattern(size_t length)
{
    Bytes out(length);
    for (size_t i = 0U; i < length; ++i) {
        out[i] = static_cast<uint8_t>((i * 7U) + 3U);
    }
    return out;
}

can_frame_t frameOf(uint32_t id, std::initializer_list<uint8_t> data, bool fd = false)
{
    can_frame_t frame{};
    frame.id = id;
    frame.fd = fd;
    frame.len = static_cast<uint8_t>(data.size());
    std::copy(data.begin(), data.end(), frame.data);
    return frame;
}

struct Node {
    isotp_link_t link{};
    const uint64_t *clock = nullptr;
    std::deque<can_frame_t> outbox;
    std::vector<can_frame_t> sent;
    std::vector<uint64_t> sentAt;
    std::vector<Bytes> received;
    std::vector<isotp_addressing_t> how;

    static bool send(void *ctx, const can_frame_t *frame)
    {
        auto *self = static_cast<Node *>(ctx);
        self->outbox.push_back(*frame);
        self->sent.push_back(*frame);
        self->sentAt.push_back(*self->clock);
        return true;
    }

    void deliver(const can_frame_t &frame, uint64_t now)
    {
        isotp_on_frame(&link, &frame, now);
        const uint8_t *data = nullptr;
        size_t length = 0U;
        isotp_addressing_t addressing = ISOTP_PHYSICAL;
        while (isotp_receive(&link, &data, &length, &addressing)) {
            received.emplace_back(data, data + length);
            how.push_back(addressing);
        }
    }
};

struct Wire {
    uint64_t now = 0U;
    Node tester;
    Node ecu;

    explicit Wire(uint8_t txDl = CAN_CLASSIC_DLEN, uint8_t blockSize = 8U, uint8_t stMin = 0U)
    {
        isotp_config_t cfg;
        isotp_default_config(&cfg, 0x7E0U, 0x7E8U, 0x7FFU);
        cfg.tx_dl = txDl;
        attach(tester, cfg);
        isotp_default_config(&cfg, 0x7E8U, 0x7E0U, 0x7DFU);
        cfg.tx_dl = txDl;
        cfg.block_size = blockSize;
        cfg.st_min = stMin;
        attach(ecu, cfg);
    }

    void attach(Node &node, const isotp_config_t &cfg)
    {
        node.clock = &now;
        const can_if_t can = {&Node::send, &node};
        isotp_init(&node.link, &cfg, &can);
    }

    bool send(const Bytes &data)
    {
        return isotp_send(&tester.link, data.data(), data.size(), now);
    }

    void step()
    {
        while (!tester.outbox.empty()) {
            const can_frame_t frame = tester.outbox.front();
            tester.outbox.pop_front();
            ecu.deliver(frame, now);
        }
        while (!ecu.outbox.empty()) {
            const can_frame_t frame = ecu.outbox.front();
            ecu.outbox.pop_front();
            tester.deliver(frame, now);
        }
        isotp_poll(&tester.link, now);
        isotp_poll(&ecu.link, now);
        now += 100U;
    }

    void run()
    {
        for (int i = 0; i < 100000; ++i) {
            step();
            if (tester.outbox.empty() && ecu.outbox.empty() && isotp_tx_idle(&tester.link)) {
                return;
            }
        }
        FAIL() << "transfer did not finish";
    }
};

} // namespace

// @verifies SWR-TP-001
TEST(IsoTp, SingleFrameIsPaddedToEightBytes)
{
    Wire wire;
    ASSERT_TRUE(wire.send(pattern(5U)));
    wire.run();
    ASSERT_EQ(wire.tester.sent.size(), 1U);
    EXPECT_EQ(wire.tester.sent[0].len, 8U);
    EXPECT_EQ(wire.tester.sent[0].data[0], 5U);
    EXPECT_EQ(wire.tester.sent[0].data[7], 0xCCU);
    ASSERT_EQ(wire.ecu.received.size(), 1U);
    EXPECT_EQ(wire.ecu.received[0], pattern(5U));
}

// @verifies SWR-TP-001
TEST(IsoTp, SegmentedTransferHonoursBlockSize)
{
    Wire wire(CAN_CLASSIC_DLEN, 4U);
    ASSERT_TRUE(wire.send(pattern(200U)));
    wire.run();
    /* first frame carries 6 bytes, the other 194 need 28 consecutive frames */
    EXPECT_EQ(wire.tester.sent.size(), 29U);
    EXPECT_EQ(wire.ecu.sent.size(), 7U) << "one flow control per block of four";
    ASSERT_EQ(wire.ecu.received.size(), 1U);
    EXPECT_EQ(wire.ecu.received[0], pattern(200U));
    for (size_t i = 1U; i < wire.tester.sent.size(); ++i) {
        EXPECT_EQ(wire.tester.sent[i].data[0], 0x20U | (i % 16U)) << "sequence number wraps";
    }
}

// @verifies SWR-TP-001
TEST(IsoTp, SeparationTimeIsHonoured)
{
    Wire wire(CAN_CLASSIC_DLEN, 0U, 5U); /* STmin 5 ms, no further flow control */
    ASSERT_TRUE(wire.send(pattern(40U)));
    wire.run();
    ASSERT_EQ(wire.ecu.received.size(), 1U);
    for (size_t i = 2U; i < wire.tester.sent.size(); ++i) {
        EXPECT_GE(wire.tester.sentAt[i] - wire.tester.sentAt[i - 1U], 5000U);
    }
}

// @verifies SWR-TP-001
TEST(IsoTp, CanFdUsesTheEscapeSingleFrame)
{
    Wire wire(CAN_FD_DLEN);
    ASSERT_TRUE(wire.send(pattern(40U)));
    wire.run();
    ASSERT_EQ(wire.tester.sent.size(), 1U);
    EXPECT_TRUE(wire.tester.sent[0].fd);
    EXPECT_EQ(wire.tester.sent[0].len, 48U) << "next valid CAN FD length";
    EXPECT_EQ(wire.tester.sent[0].data[0], 0x00U);
    EXPECT_EQ(wire.tester.sent[0].data[1], 40U);
    ASSERT_EQ(wire.ecu.received.size(), 1U);
    EXPECT_EQ(wire.ecu.received[0], pattern(40U));
}

// @verifies SWR-TP-001
TEST(IsoTp, CarriesMaximumPayloadOnBothLinkTypes)
{
    for (const uint8_t txDl : {uint8_t{CAN_CLASSIC_DLEN}, uint8_t{CAN_FD_DLEN}}) {
        Wire wire(txDl);
        ASSERT_TRUE(wire.send(pattern(ISOTP_MAX_PAYLOAD)));
        wire.run();
        ASSERT_EQ(wire.ecu.received.size(), 1U);
        EXPECT_EQ(wire.ecu.received[0], pattern(ISOTP_MAX_PAYLOAD));
        EXPECT_FALSE(wire.send(pattern(ISOTP_MAX_PAYLOAD + 1U)));
    }
}

// @verifies SWR-TP-002
TEST(IsoTp, WrongSequenceNumberAbortsReception)
{
    Wire wire;
    wire.ecu.deliver(frameOf(0x7E0U, {0x10, 0x14, 1, 2, 3, 4, 5, 6}), 0U);
    wire.ecu.deliver(frameOf(0x7E0U, {0x22, 7, 8, 9, 10, 11, 12, 13}), 0U);
    EXPECT_EQ(wire.ecu.link.rx_state, ISOTP_RX_IDLE);
    EXPECT_EQ(wire.ecu.link.last_error, ISOTP_ERR_WRONG_SN);
    EXPECT_TRUE(wire.ecu.received.empty());
}

// @verifies SWR-TP-002
TEST(IsoTp, ConsecutiveFrameTimeoutDropsTheMessage)
{
    Wire wire;
    wire.ecu.deliver(frameOf(0x7E0U, {0x10, 0x14, 1, 2, 3, 4, 5, 6}), 0U);
    isotp_poll(&wire.ecu.link, 999999U);
    EXPECT_EQ(wire.ecu.link.rx_state, ISOTP_RX_RECEIVING);
    isotp_poll(&wire.ecu.link, 1000000U);
    EXPECT_EQ(wire.ecu.link.rx_state, ISOTP_RX_IDLE);
    EXPECT_EQ(wire.ecu.link.last_error, ISOTP_ERR_TIMEOUT_CR);
}

// @verifies SWR-TP-002
TEST(IsoTp, FlowControlTimeoutAndOverflowAbortTransmission)
{
    Wire wire;
    ASSERT_TRUE(wire.send(pattern(100U)));
    EXPECT_FALSE(wire.send(pattern(3U))) << "link busy";
    isotp_poll(&wire.tester.link, 1000000U);
    EXPECT_TRUE(isotp_tx_idle(&wire.tester.link));
    EXPECT_EQ(wire.tester.link.last_error, ISOTP_ERR_TIMEOUT_BS);

    ASSERT_TRUE(wire.send(pattern(100U)));
    wire.tester.deliver(frameOf(0x7E8U, {0x32, 0, 0}), wire.now);
    EXPECT_TRUE(isotp_tx_idle(&wire.tester.link));
    EXPECT_EQ(wire.tester.link.last_error, ISOTP_ERR_OVERFLOW);

    ASSERT_TRUE(wire.send(pattern(100U)));
    wire.tester.deliver(frameOf(0x7E8U, {0x37, 0, 0}), wire.now);
    EXPECT_EQ(wire.tester.link.last_error, ISOTP_ERR_INVALID_FS);
}

// @verifies SWR-TP-002
TEST(IsoTp, WaitFramesAreTolerated_UpToTheLimit)
{
    Wire wire;
    ASSERT_TRUE(wire.send(pattern(100U)));
    for (int i = 0; i < 10; ++i) {
        wire.tester.deliver(frameOf(0x7E8U, {0x31, 0, 0}), wire.now);
    }
    EXPECT_EQ(wire.tester.link.tx_state, ISOTP_TX_WAIT_FC);
    wire.tester.deliver(frameOf(0x7E8U, {0x31, 0, 0}), wire.now);
    EXPECT_EQ(wire.tester.link.last_error, ISOTP_ERR_WAIT_LIMIT);
    EXPECT_TRUE(isotp_tx_idle(&wire.tester.link));
}

// @verifies SWR-TP-002
TEST(IsoTp, OversizeFirstFrameIsAnsweredWithOverflow)
{
    Wire wire;
    wire.ecu.deliver(frameOf(0x7E0U, {0x10, 0x00, 0x00, 0x00, 0x13, 0x88, 1, 2}), 0U);
    ASSERT_EQ(wire.ecu.sent.size(), 1U);
    EXPECT_EQ(wire.ecu.sent[0].data[0], 0x32U);
    EXPECT_EQ(wire.ecu.link.rx_state, ISOTP_RX_IDLE);
}

// @verifies SWR-TP-003
TEST(IsoTp, FunctionalSingleFrameDoesNotDisturbSegmentedReception)
{
    Wire wire;
    ASSERT_TRUE(wire.send(pattern(100U)));
    wire.ecu.deliver(wire.tester.outbox.front(), wire.now); /* first frame */
    wire.tester.outbox.pop_front();
    wire.ecu.deliver(frameOf(0x7DFU, {0x02, 0x3E, 0x80}), wire.now);
    wire.run();

    ASSERT_EQ(wire.ecu.received.size(), 2U);
    EXPECT_EQ(wire.ecu.how[0], ISOTP_FUNCTIONAL);
    EXPECT_EQ(wire.ecu.received[0], (Bytes{0x3E, 0x80}));
    EXPECT_EQ(wire.ecu.how[1], ISOTP_PHYSICAL);
    EXPECT_EQ(wire.ecu.received[1], pattern(100U));
}

// @verifies SWR-TP-002
TEST(IsoTp, PhysicalSingleFrameEndsAnOngoingReception)
{
    Wire wire;
    wire.ecu.deliver(frameOf(0x7E0U, {0x10, 0x14, 1, 2, 3, 4, 5, 6}), 0U);
    wire.ecu.deliver(frameOf(0x7E0U, {0x01, 0x3E}), 0U);
    EXPECT_EQ(wire.ecu.link.rx_state, ISOTP_RX_IDLE);
    ASSERT_EQ(wire.ecu.received.size(), 1U);
    EXPECT_EQ(wire.ecu.received[0], Bytes{0x3E});
}

// @verifies SWR-TP-002
TEST(IsoTp, MalformedFramesAreIgnored)
{
    Wire wire;
    const std::vector<can_frame_t> junk = {
        frameOf(0x7E0U, {0x00, 1, 2, 3, 4, 5, 6, 7}),    /* SF with length 0 */
        frameOf(0x7E0U, {0x08, 1, 2, 3, 4, 5, 6, 7}),    /* SF longer than a classic frame */
        frameOf(0x7E0U, {0x05, 1, 2}),                   /* SF longer than the frame */
        frameOf(0x7E0U, {0x10, 0x14, 1, 2, 3, 4, 5}),    /* first frame too short */
        frameOf(0x7E0U, {0x10, 0x07, 1, 2, 3, 4, 5, 6}), /* fits in a single frame */
        frameOf(0x7E0U, {0x21, 1, 2, 3, 4, 5, 6, 7}),    /* consecutive without first */
        frameOf(0x7E0U, {0x30, 0, 0}),                   /* flow control while idle */
        frameOf(0x7E0U, {0x40, 1}),                      /* unknown PCI type */
        frameOf(0x7E0U, {0x01, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11}), /* classic, too long */
        frameOf(0x123U, {0x01, 0x3E}),                              /* foreign identifier */
        frameOf(0x7DFU, {0x10, 0x14, 1, 2, 3, 4, 5, 6}),            /* functional multi-frame */
    };
    for (const can_frame_t &frame : junk) {
        wire.ecu.deliver(frame, 0U);
    }
    EXPECT_TRUE(wire.ecu.received.empty());
    EXPECT_TRUE(wire.ecu.sent.empty());
}

// @verifies SWR-TP-001
TEST(IsoTp, DecodesSeparationTime)
{
    EXPECT_EQ(isotp_st_min_to_us(0x00U), 0U);
    EXPECT_EQ(isotp_st_min_to_us(0x7FU), 127000U);
    EXPECT_EQ(isotp_st_min_to_us(0xF1U), 100U);
    EXPECT_EQ(isotp_st_min_to_us(0xF9U), 900U);
    EXPECT_EQ(isotp_st_min_to_us(0x80U), 127000U);
    EXPECT_EQ(isotp_st_min_to_us(0xFAU), 127000U);
}
