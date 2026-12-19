#include "vbus.h"

#include <errno.h>
#include <linux/can.h>
#include <linux/can/raw.h>
#include <net/if.h>
#include <poll.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include "can_wire.h"

static void close_fd(int *fd)
{
    if (*fd >= 0) {
        (void)close(*fd);
        *fd = -1;
    }
}

static bool open_unix(vbus_t *bus, const char *path)
{
    struct sockaddr_un address = {.sun_family = AF_UNIX};
    const size_t length = strlen(path);

    if ((length == 0U) || (length >= sizeof(address.sun_path))) {
        return false;
    }
    (void)memcpy(address.sun_path, path, length);
    bus->listen_fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (bus->listen_fd < 0) {
        return false;
    }
    (void)unlink(path);
    if ((bind(bus->listen_fd, (const struct sockaddr *)&address, sizeof(address)) != 0) ||
        (listen(bus->listen_fd, VBUS_MAX_CLIENTS) != 0)) {
        close_fd(&bus->listen_fd);
        return false;
    }
    (void)memcpy(bus->path, path, length + 1U);
    return true;
}

static bool open_socketcan(vbus_t *bus, const char *interface)
{
    const int enable = 1;
    struct ifreq request;
    struct sockaddr_can address = {.can_family = AF_CAN};
    const size_t length = strlen(interface);

    if ((length == 0U) || (length >= sizeof(request.ifr_name))) {
        return false;
    }
    bus->can_fd = socket(PF_CAN, SOCK_RAW | SOCK_CLOEXEC, CAN_RAW);
    if (bus->can_fd < 0) {
        return false;
    }
    (void)memset(&request, 0, sizeof(request));
    (void)memcpy(request.ifr_name, interface, length);
    if ((setsockopt(bus->can_fd, SOL_CAN_RAW, CAN_RAW_FD_FRAMES, &enable, sizeof(enable)) != 0) ||
        (ioctl(bus->can_fd, SIOCGIFINDEX, &request) != 0)) {
        close_fd(&bus->can_fd);
        return false;
    }
    address.can_ifindex = request.ifr_ifindex;
    if (bind(bus->can_fd, (const struct sockaddr *)&address, sizeof(address)) != 0) {
        close_fd(&bus->can_fd);
        return false;
    }
    return true;
}

bool vbus_open(vbus_t *bus, const char *spec)
{
    (void)memset(bus, 0, sizeof(*bus));
    bus->can_fd = -1;
    bus->listen_fd = -1;
    for (int i = 0; i < VBUS_MAX_CLIENTS; i++) {
        bus->clients[i] = -1;
    }
    if (strncmp(spec, "unix:", 5U) == 0) {
        return open_unix(bus, &spec[5]);
    }
    if (strncmp(spec, "socketcan:", 10U) == 0) {
        return open_socketcan(bus, &spec[10]);
    }
    return false;
}

/* Deliver to every node except the sender, like a real bus. */
static void broadcast(vbus_t *bus, const void *data, size_t length, int sender)
{
    for (int i = 0; i < VBUS_MAX_CLIENTS; i++) {
        const int fd = bus->clients[i];
        if ((fd >= 0) && (fd != sender) &&
            (send(fd, data, length, MSG_DONTWAIT | MSG_NOSIGNAL) < 0) && (errno != EAGAIN)) {
            close_fd(&bus->clients[i]);
        }
    }
}

bool vbus_send(void *ctx, const can_frame_t *frame)
{
    vbus_t *bus = ctx;
    struct canfd_frame wire;
    const size_t length = can_wire_encode(frame, &wire);

    if (bus->can_fd >= 0) {
        return write(bus->can_fd, &wire, length) == (ssize_t)length;
    }
    broadcast(bus, &wire, length, -1); /* like a controller: no listener is not an error */
    return true;
}

static void accept_client(vbus_t *bus)
{
    int fd = accept(bus->listen_fd, NULL, NULL);

    for (int i = 0; (i < VBUS_MAX_CLIENTS) && (fd >= 0); i++) {
        if (bus->clients[i] < 0) {
            bus->clients[i] = fd;
            fd = -1;
        }
    }
    close_fd(&fd); /* bus full */
}

static int receive_socketcan(vbus_t *bus, can_frame_t *frame)
{
    uint8_t buffer[CANFD_MTU];
    const ssize_t received = read(bus->can_fd, buffer, sizeof(buffer));

    if (received < 0) {
        return ((errno == EINTR) || (errno == EAGAIN)) ? 0 : -1;
    }
    return can_wire_decode(buffer, (size_t)received, frame) ? 1 : 0;
}

static int receive_unix(vbus_t *bus, const struct pollfd *fds, can_frame_t *frame)
{
    uint8_t buffer[CANFD_MTU];
    int result = 0;

    for (int i = 0; (i < VBUS_MAX_CLIENTS) && (result == 0); i++) {
        const int fd = bus->clients[i];
        if ((fd >= 0) && (fds[i + 1].fd == fd) && (fds[i + 1].revents != 0)) {
            const ssize_t received = recv(fd, buffer, sizeof(buffer), MSG_DONTWAIT | MSG_TRUNC);
            if ((received == 0) || ((received < 0) && (errno != EAGAIN))) {
                close_fd(&bus->clients[i]);
            } else if ((received > 0) && can_wire_decode(buffer, (size_t)received, frame)) {
                broadcast(bus, buffer, (size_t)received, fd);
                result = 1;
            } else {
                /* malformed datagram: dropped, as a controller would */
            }
        }
    }
    if ((fds[0].revents & POLLIN) != 0) {
        accept_client(bus);
    }
    return result;
}

int vbus_receive(vbus_t *bus, can_frame_t *frame, int timeout_ms)
{
    struct pollfd fds[1 + VBUS_MAX_CLIENTS];
    nfds_t count = 1;

    fds[0] =
        (struct pollfd){.fd = (bus->can_fd >= 0) ? bus->can_fd : bus->listen_fd, .events = POLLIN};
    if (bus->can_fd < 0) {
        for (int i = 0; i < VBUS_MAX_CLIENTS; i++) {
            fds[i + 1] = (struct pollfd){.fd = bus->clients[i], .events = POLLIN};
        }
        count = 1 + VBUS_MAX_CLIENTS;
    }
    const int ready = poll(fds, count, timeout_ms);
    if (ready < 0) {
        return (errno == EINTR) ? 0 : -1;
    }
    if (ready == 0) {
        return 0;
    }
    return (bus->can_fd >= 0) ? receive_socketcan(bus, frame) : receive_unix(bus, fds, frame);
}

void vbus_close(vbus_t *bus)
{
    for (int i = 0; i < VBUS_MAX_CLIENTS; i++) {
        close_fd(&bus->clients[i]);
    }
    if (bus->listen_fd >= 0) {
        close_fd(&bus->listen_fd);
        (void)unlink(bus->path);
    }
    close_fd(&bus->can_fd);
}
