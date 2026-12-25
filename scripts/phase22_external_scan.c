/* Benign directed controls only. Explicitly typed public libyara overrides. */
#include <yara.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <math.h>

static int matches;
static int callback(YR_SCAN_CONTEXT* context, int message, void* data, void* user) {
  (void)context; (void)data; (void)user;
  if (message == CALLBACK_MSG_RULE_MATCHING) matches++;
  return CALLBACK_CONTINUE;
}

int main(int argc, char** argv) {
  if (argc != 2 && argc != 4) return 2;
  YR_RULES* rules = NULL;
  int init = yr_initialize();
  if (init != ERROR_SUCCESS) return 3;
  int loaded = yr_rules_load(argv[1], &rules);
  int defined = 0, scanned = -1;
  if (loaded == ERROR_SUCCESS && argc == 4) {
    char* end = NULL;
    errno = 0;
    if (!strcmp(argv[2], "string")) defined = yr_rules_define_string_variable(rules, "ext", argv[3]);
    else if (!strcmp(argv[2], "boolean")) {
      if (strcmp(argv[3], "true") && strcmp(argv[3], "false")) defined = -2;
      else defined = yr_rules_define_boolean_variable(rules, "ext", !strcmp(argv[3], "true"));
    } else if (!strcmp(argv[2], "integer")) {
      long long value = strtoll(argv[3], &end, 10);
      defined = errno || end == argv[3] || *end ? -2 : yr_rules_define_integer_variable(rules, "ext", value);
    } else if (!strcmp(argv[2], "float")) {
      double value = strtod(argv[3], &end);
      defined = errno || end == argv[3] || *end || !isfinite(value) ? -2 : yr_rules_define_float_variable(rules, "ext", value);
    } else defined = -2;
  }
  if (loaded == ERROR_SUCCESS && defined == ERROR_SUCCESS)
    scanned = yr_rules_scan_mem(rules, (const unsigned char*)"", 0, 0, callback, NULL, 0);
  printf("{\"version\":\"%s\",\"load_error\":%d,\"define_error\":%d,\"scan_error\":%d,\"matches\":%d}\n",
         YR_VERSION, loaded, defined, scanned, matches);
  if (rules) yr_rules_destroy(rules);
  yr_finalize();
  return 0;
}
