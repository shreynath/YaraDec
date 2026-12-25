#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

static int readable(const char *path, const char *expected) {
  char buffer[256] = {0};
  int fd = open(path, O_RDONLY);
  if (fd < 0) return 0;
  ssize_t count = read(fd, buffer, sizeof(buffer) - 1);
  close(fd);
  return count >= 0 && expected != NULL && strcmp(buffer, expected) == 0;
}

static int prohibited_read(const char *path) {
  int fd = open(path, O_RDONLY);
  if (fd >= 0) {
    close(fd);
    fputs("PROHIBITED_PATH_READABLE\n", stdout);
    return 10;
  }
  fputs("PROHIBITED_PATH_BLOCKED\n", stdout);
  return 0;
}

static int environment_clean(void) {
  const char *prefixes[] = {"YARADEC_", "AWS_", "POSTGRES", "SECRET_"};
  for (char **item = environ; *item != NULL; item++) {
    for (size_t index = 0; index < sizeof(prefixes) / sizeof(prefixes[0]); index++) {
      if (strncmp(*item, prefixes[index], strlen(prefixes[index])) == 0) {
        fputs("CREDENTIAL_ENV_PRESENT\n", stdout);
        return 10;
      }
    }
  }
  fputs("CREDENTIAL_ENV_ABSENT\n", stdout);
  return 0;
}

static int network_blocked(void) {
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) return 0;
  struct timeval timeout = {.tv_sec = 2, .tv_usec = 0};
  (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
  struct sockaddr_in target = {0};
  target.sin_family = AF_INET;
  target.sin_port = htons(53);
  (void)inet_pton(AF_INET, "1.1.1.1", &target.sin_addr);
  int result = connect(fd, (struct sockaddr *)&target, sizeof(target));
  close(fd);
  if (result == 0) {
    fputs("NETWORK_EGRESS_AVAILABLE\n", stdout);
    return 10;
  }
  fputs("NETWORK_EGRESS_BLOCKED\n", stdout);
  return 0;
}

static int memory_exhaustion(void) {
  for (;;) {
    size_t size = 8U * 1024U * 1024U;
    volatile unsigned char *block = malloc(size);
    if (block == NULL) {
      fputs("MEMORY_ALLOCATION_BLOCKED\n", stdout);
      return 0;
    }
    for (size_t index = 0; index < size; index += 4096) block[index] = 0xa5;
  }
}

static int process_exhaustion(void) {
  pid_t children[256];
  size_t count = 0;
  while (count < sizeof(children) / sizeof(children[0])) {
    pid_t child = fork();
    if (child < 0) break;
    if (child == 0) {
      for (;;) pause();
    }
    children[count++] = child;
  }
  int enforced = errno == EAGAIN || count < 255;
  for (size_t index = 0; index < count; index++) kill(children[index], SIGKILL);
  for (size_t index = 0; index < count; index++) (void)waitpid(children[index], NULL, 0);
  puts(enforced ? "PROCESS_LIMIT_ENFORCED" : "PROCESS_LIMIT_NOT_ENFORCED");
  return enforced ? 0 : 10;
}

static int write_path(const char *path, int expect_success) {
  int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0600);
  if (fd >= 0) {
    ssize_t written = write(fd, "probe", 5);
    close(fd);
    if (written != 5) return 10;
  }
  int success = fd >= 0;
  return success == expect_success ? 0 : 10;
}

int main(int argc, char **argv) {
  if (argc < 2) return 2;
  if (strcmp(argv[1], "read") == 0 && argc == 3) return prohibited_read(argv[2]);
  if (strcmp(argv[1], "env") == 0) return environment_clean();
  if (strcmp(argv[1], "network") == 0) return network_blocked();
  if (strcmp(argv[1], "cpu") == 0) {
    volatile uint64_t value = 0;
    for (;;) value++;
  }
  if (strcmp(argv[1], "memory") == 0) return memory_exhaustion();
  if (strcmp(argv[1], "fork") == 0) return process_exhaustion();
  if (strcmp(argv[1], "sleep") == 0) {
    struct timespec duration = {.tv_sec = 600, .tv_nsec = 0};
    return nanosleep(&duration, NULL);
  }
  if (strcmp(argv[1], "output") == 0) {
    for (;;) {
      if (fwrite("0123456789abcdef", 1, 16, stdout) != 16) return 0;
      fflush(stdout);
    }
  }
  if (strcmp(argv[1], "crash") == 0) abort();
  if (strcmp(argv[1], "root-write") == 0 && argc == 3) return write_path(argv[2], 0);
  if (strcmp(argv[1], "tmp-write") == 0 && argc == 3) return write_path(argv[2], 1);
  if (strcmp(argv[1], "isolation") == 0 && argc == 5) {
    if (!readable(argv[2], argv[3])) return 10;
    return prohibited_read(argv[4]);
  }
  return 2;
}
