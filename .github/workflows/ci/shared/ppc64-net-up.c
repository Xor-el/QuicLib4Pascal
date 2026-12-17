/* Brings up the network of the PowerPC64 BE guest: loads the NIC driver module, then sets lo up
   and gives eth0 a static IPv4 address and a default route. The guest root filesystem has no
   insmod, ip or ifconfig, and its kernel has no built-in NIC driver.
   Usage: ppc64-net-up <module.ko> <address> <netmask> <gateway> */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <net/route.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

static void fail(const char *what)
{
  fprintf(stderr, "%s: %s\n", what, strerror(errno));
  exit(1);
}

static void set_addr(struct sockaddr *sa, const char *text)
{
  struct sockaddr_in *in = (struct sockaddr_in *)sa;

  memset(in, 0, sizeof(*in));
  in->sin_family = AF_INET;
  if (inet_pton(AF_INET, text, &in->sin_addr) != 1) {
    fprintf(stderr, "bad address %s\n", text);
    exit(1);
  }
}

static void set_up(int s, const char *name)
{
  struct ifreq r;

  memset(&r, 0, sizeof(r));
  strncpy(r.ifr_name, name, IFNAMSIZ - 1);
  if (ioctl(s, SIOCGIFFLAGS, &r) != 0)
    fail("SIOCGIFFLAGS");
  r.ifr_flags |= IFF_UP;
  if (ioctl(s, SIOCSIFFLAGS, &r) != 0)
    fail("SIOCSIFFLAGS");
}

int main(int argc, char **argv)
{
  struct ifreq r;
  struct rtentry rt;
  int fd, s;

  if (argc != 5) {
    fprintf(stderr, "usage: %s module address netmask gateway\n", argv[0]);
    return 1;
  }
  fd = open(argv[1], O_RDONLY);
  if (fd < 0)
    fail("open module");
  if (syscall(SYS_finit_module, fd, "", 0) != 0)
    fail("finit_module");
  close(fd);

  s = socket(AF_INET, SOCK_DGRAM, 0);
  if (s < 0)
    fail("socket");
  set_up(s, "lo");

  memset(&r, 0, sizeof(r));
  strncpy(r.ifr_name, "eth0", IFNAMSIZ - 1);
  set_addr(&r.ifr_addr, argv[2]);
  if (ioctl(s, SIOCSIFADDR, &r) != 0)
    fail("SIOCSIFADDR");
  set_addr(&r.ifr_netmask, argv[3]);
  if (ioctl(s, SIOCSIFNETMASK, &r) != 0)
    fail("SIOCSIFNETMASK");
  set_up(s, "eth0");

  memset(&rt, 0, sizeof(rt));
  set_addr(&rt.rt_dst, "0.0.0.0");
  set_addr(&rt.rt_genmask, "0.0.0.0");
  set_addr(&rt.rt_gateway, argv[4]);
  rt.rt_flags = RTF_UP | RTF_GATEWAY;
  if (ioctl(s, SIOCADDRT, &rt) != 0)
    fail("SIOCADDRT");
  puts("network up");
  return 0;
}
