/**
 * libFuzzer target: a complete ECU. The input is a script of requests (some
 * long enough to be segmented), raw frames, power cycles and time jumps. A
 * legitimate unlock step lets the fuzzer reach the programming services that
 * sit behind SecurityAccess.
 */
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <string>

#include "bench.hpp"

namespace
{

const bench::Bytes &goldenFlash()
{
    static const bench::Bytes golden = [] {
        bench::Flash flash;
        bench::provision(flash);
        return flash.memory;
    }();
    return golden;
}

} // namespace

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
    (void)goldenFlash();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    bench::EcuBench ecu(goldenFlash());
    size_t at = 0U;
    auto next = [&]() -> uint8_t { return (at < size) ? data[at++] : uint8_t{0}; };

    for (int operations = 0; at < size && operations < 40; ++operations) {
        try {
            switch (next() % 6U) {
            case 0U: {
                bench::Bytes request(1U + (next() % 48U));
                for (uint8_t &byte : request) {
                    byte = next();
                }
                (void)ecu.request(request);
                break;
            }
            case 1U: {
                bench::Bytes request(1U + (next() % 7U));
                for (uint8_t &byte : request) {
                    byte = next();
                }
                (void)ecu.functional(request);
                break;
            }
            case 2U:
                ecu.advance(static_cast<uint64_t>(next()) * 50000U);
                break;
            case 3U:
                ecu.enterProgramming();
                (void)ecu.unlock();
                break;
            case 4U: {
                can_frame_t frame{};
                frame.id = ((next() & 1U) != 0U) ? ECU_REQUEST_ID : ECU_FUNCTIONAL_ID;
                frame.len = static_cast<uint8_t>(next() % (CAN_CLASSIC_DLEN + 1U));
                for (uint8_t i = 0U; i < frame.len; ++i) {
                    frame.data[i] = next();
                }
                ecu.injectFrame(frame);
                break;
            }
            default:
                ecu.powerCycle();
                break;
            }
        } catch (const std::exception &error) {
            /* Bench preconditions (e.g. a busy tester link) are not findings; a
             * bus that never becomes idle is a livelock in the ECU. */
            if (std::strstr(error.what(), "livelock") != nullptr) {
                std::abort();
            }
        }
    }
    return 0;
}
