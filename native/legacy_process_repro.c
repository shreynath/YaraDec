/* Benign reproducer: only scan our own child running upstream's mapper helper. */
#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <yara.h>
static int matched;
static int callback(YR_SCAN_CONTEXT* context, int message, void* data, void* user) {
  (void)context; (void)data; (void)user;
  if (message == CALLBACK_MSG_RULE_MATCHING) matched++;
  return CALLBACK_CONTINUE;
}
int main(int argc, char** argv) {
  if (argc != 3) return 2;
  char path[] = "./repro-XXXXXX";
  int fd = mkstemp(path);
  if (fd < 0) return 3;
  char data[16384] = {0};
  if (strcmp(argv[2], "open") == 0) memcpy(data, "Hello, world!", 13);
  if (write(fd, data, sizeof(data)) != sizeof(data)) return 4;
  struct stat st; if (fstat(fd, &st)) return 5; close(fd);
  pid_t pid = fork();
  if (pid == 0) { execl(argv[1], argv[1], argv[2], path, (char*)NULL); _exit(9); }
  if (pid < 0) return 6;
  sleep(1);
  YR_COMPILER* compiler; YR_RULES* rules;
  if (yr_initialize() || yr_compiler_create(&compiler)) return 7;
  if (yr_compiler_add_string(compiler, "rule R {strings:$a=\"Hello, world!\" condition:$a}", NULL)) return 8;
  if (yr_compiler_get_rules(compiler, &rules)) return 10;
  int result = yr_rules_scan_proc(rules, pid, 0, callback, NULL, 5);
  kill(pid, SIGTERM); waitpid(pid, NULL, 0); unlink(path);
  printf("{\"mode\":\"%s\",\"device_major\":%u,\"device_minor\":%u,\"scan_error\":%d,\"matched\":%d}\n", argv[2], major(st.st_dev), minor(st.st_dev), result, matched);
  yr_rules_destroy(rules); yr_compiler_destroy(compiler); yr_finalize();
  return 0;
}
