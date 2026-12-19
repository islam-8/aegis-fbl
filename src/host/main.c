/**
 * @file main.c
 * @brief vecu: the bootloader running as a virtual ECU on Linux.
 *
 *   vecu provision --flash F --hw-id 0x00A10001 --serial S --vin V
 *                  --pubkey FILE --sa-key FILE --image FILE [--slot-kib 256]
 *   vecu run --flash F --bus unix:/tmp/aegis.sock [--fd] [--trace] [--sa-delay-ms N]
 *   vecu info --flash F
 */
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <time.h>
#include <unistd.h>

#include "aegis/ecu.h"
#include "flash_sim.h"
#include "vbus.h"

#define DEFAULT_SLOT_KIB 256UL
#define IDLE_WAIT_MS 10
#define SENDING_WAIT_MS 1

typedef struct {
    const char *flash;
    const char *bus;
    const char *hw_id;
    const char *serial;
    const char *vin;
    const char *public_key;
    const char *sa_key;
    const char *image;
    unsigned long slot_kib;
    unsigned long sa_delay_ms;
    bool fd;
    bool trace;
} options_t;

typedef struct {
    vbus_t bus;
    bool trace;
    uint64_t epoch_us;
} host_t;

static volatile sig_atomic_t stop_requested = 0;

static void request_stop(int signal_number)
{
    (void)signal_number;
    stop_requested = 1;
}

static uint64_t monotonic_us(void)
{
    struct timespec now;

    (void)clock_gettime(CLOCK_MONOTONIC, &now);
    return ((uint64_t)now.tv_sec * 1000000ULL) + ((uint64_t)now.tv_nsec / 1000ULL);
}

static double elapsed_seconds(const host_t *host)
{
    return (double)(monotonic_us() - host->epoch_us) / 1e6;
}

static bool host_rng(void *ctx, uint8_t *out, size_t length)
{
    (void)ctx;
    return getrandom(out, length, 0) == (ssize_t)length;
}

static const char *slot_name(uint8_t slot)
{
    return (slot == AEGIS_SLOT_A) ? "A" : ((slot == AEGIS_SLOT_B) ? "B" : "-");
}

static const char *reason_name(uint8_t reason)
{
    static const char *const names[] = {"confirmed", "trial", "fallback", "programming request",
                                        "no valid application"};
    return (reason < (sizeof(names) / sizeof(names[0]))) ? names[reason] : "?";
}

static const char *image_result_name(uint8_t result)
{
    static const char *const names[] = {"OK",
                                        "bad header",
                                        "wrong hardware",
                                        "rollback refused",
                                        "digest mismatch",
                                        "bad signature",
                                        "flash error",
                                        "wrong state"};
    return (result < (sizeof(names) / sizeof(names[0]))) ? names[result] : "?";
}

static const char *slot_state_name(uint8_t state)
{
    static const char *const names[] = {"empty", "verified", "confirmed", "rejected"};
    return (state < (sizeof(names) / sizeof(names[0]))) ? names[state] : "?";
}

static void log_event(void *ctx, const ecu_event_t *event)
{
    const host_t *host = ctx;
    const unsigned major = (unsigned)((event->version >> 16U) & 0xFFU);
    const unsigned minor = (unsigned)((event->version >> 8U) & 0xFFU);
    const unsigned patch = (unsigned)(event->version & 0xFFU);

    (void)printf("[%9.3f] ", elapsed_seconds(host));
    switch (event->type) {
    case ECU_EVENT_BOOT_APPLICATION:
        (void)printf("BOOT  slot %s v%u.%u.%u (%s)\n", slot_name(event->slot), major, minor, patch,
                     reason_name(event->detail));
        break;
    case ECU_EVENT_BOOT_BOOTLOADER:
        (void)printf("BOOT  staying in bootloader (%s)\n", reason_name(event->detail));
        break;
    case ECU_EVENT_APP_CRASH:
        (void)printf("APP   slot %s v%u.%u.%u failed start-up, watchdog reset\n",
                     slot_name(event->slot), major, minor, patch);
        break;
    case ECU_EVENT_ROLLBACK:
        (void)printf("BOOT  trial abandoned, ROLLBACK\n");
        break;
    case ECU_EVENT_CONFIRMED:
        (void)printf("APP   slot %s v%u.%u.%u self-test passed: CONFIRMED\n",
                     slot_name(event->slot), major, minor, patch);
        break;
    case ECU_EVENT_RESET:
        (void)printf("ECU   reset\n");
        break;
    case ECU_EVENT_SESSION_TIMEOUT:
        (void)printf("UDS   S3 timeout, default session\n");
        break;
    case ECU_EVENT_VERIFY_RESULT:
        (void)printf("FBL   checkMemory slot %s: %s\n", slot_name(event->slot),
                     image_result_name(event->detail));
        break;
    case ECU_EVENT_ACTIVATED:
        (void)printf("FBL   slot %s armed for trial boot\n", slot_name(event->slot));
        break;
    case ECU_EVENT_SECURITY_LOCKOUT:
        (void)printf("UDS   security access lockout\n");
        break;
    default:
        (void)printf("ECU   event %d\n", (int)event->type);
        break;
    }
}

static void trace_frame(const host_t *host, const char *direction, const can_frame_t *frame)
{
    if (!host->trace) {
        return;
    }
    (void)printf("(%10.6f) %s %03X [%2u]", elapsed_seconds(host), direction, (unsigned)frame->id,
                 (unsigned)frame->len);
    for (uint8_t i = 0U; i < frame->len; i++) {
        (void)printf(" %02X", (unsigned)frame->data[i]);
    }
    (void)printf("\n");
}

static bool traced_send(void *ctx, const can_frame_t *frame)
{
    host_t *host = ctx;

    trace_frame(host, "tx", frame);
    return vbus_send(&host->bus, frame);
}

static int hex_digit(int c)
{
    if ((c >= '0') && (c <= '9')) {
        return c - '0';
    }
    if ((c >= 'a') && (c <= 'f')) {
        return c - 'a' + 10;
    }
    if ((c >= 'A') && (c <= 'F')) {
        return c - 'A' + 10;
    }
    return -1;
}

/* Reads exactly `length` bytes written as hex; whitespace is ignored. */
static bool read_hex_file(const char *path, uint8_t *out, size_t length)
{
    FILE *file = fopen(path, "r");
    size_t nibbles = 0U;
    bool ok = file != NULL;
    int c;

    while (ok && ((c = fgetc(file)) != EOF)) {
        if ((c == ' ') || (c == '\n') || (c == '\r') || (c == '\t')) {
            continue;
        }
        const int value = hex_digit(c);
        if ((value < 0) || (nibbles >= (2U * length))) {
            ok = false;
        } else {
            out[nibbles / 2U] =
                (uint8_t)(((nibbles % 2U) == 0U) ? (value << 4) : (out[nibbles / 2U] | value));
            nibbles++;
        }
    }
    if (file != NULL) {
        (void)fclose(file);
    }
    return ok && (nibbles == (2U * length));
}

static uint8_t *read_file(const char *path, size_t limit, size_t *length)
{
    FILE *file = fopen(path, "rb");
    uint8_t *data = (file != NULL) ? calloc(1U, limit + 1U) : NULL;

    *length = 0U;
    if (data != NULL) {
        *length = fread(data, 1U, limit + 1U, file);
        if (*length > limit) {
            free(data);
            data = NULL;
        }
    }
    if (file != NULL) {
        (void)fclose(file);
    }
    return data;
}

static bool parse_options(int argc, char **argv, options_t *options)
{
    const struct {
        const char *name;
        const char **target;
    } values[] = {
        {"--flash", &options->flash},   {"--bus", &options->bus},
        {"--hw-id", &options->hw_id},   {"--serial", &options->serial},
        {"--vin", &options->vin},       {"--pubkey", &options->public_key},
        {"--sa-key", &options->sa_key}, {"--image", &options->image},
    };

    for (int i = 2; i < argc; i++) {
        bool known = false;
        if (strcmp(argv[i], "--fd") == 0) {
            options->fd = true;
            continue;
        }
        if (strcmp(argv[i], "--trace") == 0) {
            options->trace = true;
            continue;
        }
        if ((i + 1) >= argc) {
            (void)fprintf(stderr, "vecu: %s needs a value\n", argv[i]);
            return false;
        }
        for (size_t k = 0U; k < (sizeof(values) / sizeof(values[0])); k++) {
            if (strcmp(argv[i], values[k].name) == 0) {
                *values[k].target = argv[i + 1];
                known = true;
            }
        }
        if (strcmp(argv[i], "--slot-kib") == 0) {
            options->slot_kib = strtoul(argv[i + 1], NULL, 10);
            known = true;
        }
        if (strcmp(argv[i], "--sa-delay-ms") == 0) {
            options->sa_delay_ms = strtoul(argv[i + 1], NULL, 10);
            known = true;
        }
        if (!known) {
            (void)fprintf(stderr, "vecu: unknown option %s\n", argv[i]);
            return false;
        }
        i++;
    }
    return true;
}

static int fail(const char *message)
{
    (void)fprintf(stderr, "vecu: %s\n", message);
    return EXIT_FAILURE;
}

static bool open_flash(flash_sim_t *sim, const char *path, aegis_layout_t *layout)
{
    if (!flash_sim_open(sim, path, 0U)) {
        return false;
    }
    layout->slot_size = (sim->size > AEGIS_SLOT_BASE_ADDR)
                            ? ((sim->size - AEGIS_SLOT_BASE_ADDR) / AEGIS_SLOT_COUNT)
                            : 0U;
    if (!aegis_layout_valid(layout) || (aegis_flash_size(layout) != sim->size)) {
        flash_sim_close(sim);
        return false;
    }
    return true;
}

static bool identity_options_present(const options_t *options)
{
    return (options->hw_id != NULL) && (options->serial != NULL) && (options->vin != NULL) &&
           (options->public_key != NULL) && (options->sa_key != NULL);
}

static bool build_identity(const options_t *options, provisioning_t *identity)
{
    (void)memset(identity, 0, sizeof(*identity));
    if (!identity_options_present(options)) {
        return false;
    }
    const size_t serial_length = strlen(options->serial);
    if ((serial_length == 0U) || (serial_length > AEGIS_SERIAL_LENGTH) ||
        (strlen(options->vin) != AEGIS_VIN_LENGTH)) {
        return false;
    }
    identity->hw_id = (uint32_t)strtoul(options->hw_id, NULL, 0);
    (void)memcpy(identity->serial, options->serial, serial_length);
    (void)memcpy(identity->vin, options->vin, AEGIS_VIN_LENGTH);
    return read_hex_file(options->public_key, identity->public_key, CRYPTO_P256_PUBKEY_SIZE) &&
           read_hex_file(options->sa_key, identity->sa_key, AEGIS_SA_KEY_SIZE);
}

/* Factory programming: identity, a verified image in slot A and the first journal record. */
static aegis_status_t write_factory_state(flash_sim_t *sim, const aegis_layout_t *layout,
                                          const provisioning_t *identity, uint8_t *image,
                                          size_t length, image_header_t *header)
{
    nvm_t nvm;
    const size_t padded = (length + AEGIS_PHRASE_SIZE - 1U) & ~(size_t)(AEGIS_PHRASE_SIZE - 1U);
    const image_policy_t policy = {
        .hw_id = identity->hw_id, .public_key = identity->public_key, .min_security_version = 0U};

    aegis_status_t status = provisioning_write(&sim->dev, identity);
    if (status != AEGIS_OK) {
        return status;
    }
    (void)memset(&image[length], 0xFF, padded - length);
    status = sim->dev.program(sim->dev.ctx, aegis_slot_address(layout, AEGIS_SLOT_A), image,
                              (uint32_t)padded);
    if (status != AEGIS_OK) {
        return status;
    }
    if (image_verify(&sim->dev, aegis_slot_address(layout, AEGIS_SLOT_A), layout->slot_size,
                     &policy, header) != IMAGE_OK) {
        return AEGIS_ERR_CORRUPT;
    }
    status = nvm_mount(&nvm, &sim->dev);
    if (status != AEGIS_OK) {
        return status;
    }
    boot_record_t record = nvm.current;
    record.confirmed_slot = AEGIS_SLOT_A;
    record.slot_state[AEGIS_SLOT_A] = (uint8_t)SLOT_CONFIRMED;
    record.min_security_version = header->security_version;
    return nvm_commit(&nvm, &record);
}

static int command_provision(const options_t *options)
{
    provisioning_t identity;
    image_header_t header;
    flash_sim_t sim;
    const aegis_layout_t layout = {.slot_size = (uint32_t)(options->slot_kib * 1024UL)};
    size_t length = 0U;

    if ((options->flash == NULL) || (options->image == NULL) || !aegis_layout_valid(&layout)) {
        return fail("provision needs --flash, --image and a slot size of 4..1024 KiB (x4)");
    }
    if (!build_identity(options, &identity)) {
        return fail("invalid identity (hw-id, serial <= 16, VIN = 17, pubkey/sa-key hex files)");
    }
    uint8_t *image = read_file(options->image, layout.slot_size, &length);
    if ((image == NULL) || (length <= IMAGE_HEADER_SIZE)) {
        free(image);
        return fail("cannot read the factory image or it does not fit the slot");
    }
    if (!flash_sim_open(&sim, options->flash, aegis_flash_size(&layout))) {
        free(image);
        return fail("cannot create the flash image");
    }
    const aegis_status_t status =
        write_factory_state(&sim, &layout, &identity, image, length, &header);
    flash_sim_close(&sim);
    free(image);
    if (status != AEGIS_OK) {
        (void)unlink(options->flash);
        return fail("factory image rejected (signature, digest or hardware ID)");
    }
    (void)printf(
        "provisioned %s: hw 0x%08X, slots 2 x %lu KiB, factory v%u.%u.%u\n", options->flash,
        (unsigned)identity.hw_id, options->slot_kib, (unsigned)((header.sw_version >> 16U) & 0xFFU),
        (unsigned)((header.sw_version >> 8U) & 0xFFU), (unsigned)(header.sw_version & 0xFFU));
    return EXIT_SUCCESS;
}

static int command_info(const options_t *options)
{
    flash_sim_t sim;
    aegis_layout_t layout;
    nvm_t nvm;

    if ((options->flash == NULL) || !open_flash(&sim, options->flash, &layout)) {
        return fail("cannot open the flash image");
    }
    if (nvm_mount(&nvm, &sim.dev) != AEGIS_OK) {
        flash_sim_close(&sim);
        return fail("cannot read the boot journal");
    }
    const boot_record_t *record = &nvm.current;
    (void)printf("journal sequence      %u\n", (unsigned)record->sequence);
    (void)printf("confirmed slot        %s\n", slot_name(record->confirmed_slot));
    (void)printf("trial slot            %s (%u attempts left)\n", slot_name(record->trial_slot),
                 (unsigned)record->trial_attempts_left);
    (void)printf("slot A / slot B       %s / %s\n", slot_state_name(record->slot_state[0]),
                 slot_state_name(record->slot_state[1]));
    (void)printf("min security version  %u\n", (unsigned)record->min_security_version);
    flash_sim_close(&sim);
    return EXIT_SUCCESS;
}

static void install_signal_handlers(void)
{
    struct sigaction action;

    (void)memset(&action, 0, sizeof(action));
    action.sa_handler = request_stop;
    (void)sigaction(SIGINT, &action, NULL);
    (void)sigaction(SIGTERM, &action, NULL);
}

static void event_loop(host_t *host, ecu_t *ecu)
{
    can_frame_t frame;

    while (stop_requested == 0) {
        int timeout = IDLE_WAIT_MS;
        if (ecu_has_pending_work(ecu)) {
            timeout = 0;
        } else if (!isotp_tx_idle(&ecu->isotp)) {
            timeout = SENDING_WAIT_MS;
        }
        const int received = vbus_receive(&host->bus, &frame, timeout);
        if (received < 0) {
            (void)fprintf(stderr, "vecu: bus error: %s\n", strerror(errno));
            break;
        }
        if (received == 1) {
            trace_frame(host, "rx", &frame);
            ecu_on_can_frame(ecu, &frame, monotonic_us());
        }
        ecu_poll(ecu, monotonic_us());
    }
}

static int command_run(const options_t *options)
{
    static ecu_t ecu; /* large: transport buffers live here */
    static host_t host;
    flash_sim_t sim;
    aegis_layout_t layout;

    if ((options->flash == NULL) || (options->bus == NULL)) {
        return fail("run needs --flash and --bus");
    }
    if (!open_flash(&sim, options->flash, &layout)) {
        return fail("cannot open the flash image");
    }
    if (!vbus_open(&host.bus, options->bus)) {
        flash_sim_close(&sim);
        return fail("cannot open the bus (unix:<path> or socketcan:<interface>)");
    }
    host.trace = options->trace;
    host.epoch_us = monotonic_us();
    install_signal_handlers();

    const ecu_config_t config = {
        .flash = &sim.dev,
        .layout = layout,
        .can = {.send = traced_send, .ctx = &host},
        .rng = host_rng,
        .on_event = log_event,
        .event_ctx = &host,
        .security_delay_us = (uint64_t)options->sa_delay_ms * 1000ULL,
        .tx_dl = options->fd ? CAN_FD_DLEN : CAN_CLASSIC_DLEN,
    };
    int result = EXIT_SUCCESS;

    if (ecu_power_on(&ecu, &config, monotonic_us()) != AEGIS_OK) {
        result = fail("ECU is not provisioned");
    } else {
        (void)printf("[%9.3f] ECU   listening on %s\n", elapsed_seconds(&host), options->bus);
        event_loop(&host, &ecu);
    }
    vbus_close(&host.bus);
    flash_sim_close(&sim);
    return result;
}

typedef struct {
    const char *name;
    int (*run)(const options_t *options);
} command_t;

int main(int argc, char **argv)
{
    static const command_t commands[] = {
        {"provision", command_provision}, {"run", command_run}, {"info", command_info}};
    options_t options = {.slot_kib = DEFAULT_SLOT_KIB,
                         .sa_delay_ms = ECU_DEFAULT_SECURITY_DELAY_US / 1000ULL};
    const command_t *selected = NULL;
    int result = EXIT_FAILURE;

    (void)setvbuf(stdout, NULL, _IOLBF, 0);
    if ((argc >= 2) && parse_options(argc, argv, &options)) {
        for (size_t i = 0U; i < (sizeof(commands) / sizeof(commands[0])); i++) {
            if (strcmp(argv[1], commands[i].name) == 0) {
                selected = &commands[i];
            }
        }
    }
    if (selected != NULL) {
        result = selected->run(&options);
    } else {
        (void)fprintf(stderr, "usage: vecu provision|run|info [options]\n");
    }
    return result;
}
