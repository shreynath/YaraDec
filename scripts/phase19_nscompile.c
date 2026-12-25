/* Namespace-aware YARA compiler harness.

   Each manifest line is "<namespace>\t<path>". The namespace is passed to
   yr_compiler_add_file. It is not inserted into the rule source.
   An optional defines file has lines "<type>\t<name>\t<value>" with type
   string, integer, boolean, or float. Values are caller-supplied. This
   program does not invent them.
*/
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <yara.h>

static int g_errors = 0;

static void on_diagnostic(
    int error_level,
    const char* file_name,
    int line_number,
    const YR_RULE* rule,
    const char* message,
    void* user_data) {
  const char* rule_name = "-";
  const char* namespace_name = "-";
  (void)user_data;
  if (rule != NULL && rule->identifier != NULL) {
    rule_name = rule->identifier;
  }
  if (rule != NULL && rule->ns != NULL && rule->ns->name != NULL) {
    namespace_name = rule->ns->name;
  }
  fprintf(
      stderr,
      "diagnostic level=%d file=%s line=%d namespace=%s rule=%s message=%s\n",
      error_level,
      file_name != NULL ? file_name : "-",
      line_number,
      namespace_name,
      rule_name,
      message != NULL ? message : "");
  if (error_level == YARA_ERROR_LEVEL_ERROR) {
    g_errors++;
  }
}

static int define_one(YR_COMPILER* compiler, char* line) {
  char* type = line;
  char* name = strchr(line, '\t');
  char* value;
  char* end = NULL;
  long long integer_value;
  double float_value;
  if (name == NULL) {
    return 1;
  }
  *name++ = '\0';
  value = strchr(name, '\t');
  if (value == NULL) {
    return 1;
  }
  *value++ = '\0';
  if (strcmp(type, "string") == 0) {
    return yr_compiler_define_string_variable(compiler, name, value);
  }
  if (strcmp(type, "integer") == 0) {
    errno = 0;
    integer_value = strtoll(value, &end, 10);
    if (errno != 0 || end == value || *end != '\0') {
      return 1;
    }
    return yr_compiler_define_integer_variable(compiler, name, (int64_t)integer_value);
  }
  if (strcmp(type, "boolean") == 0) {
    if (strcmp(value, "true") == 0) {
      return yr_compiler_define_boolean_variable(compiler, name, 1);
    }
    if (strcmp(value, "false") == 0) {
      return yr_compiler_define_boolean_variable(compiler, name, 0);
    }
    return 1;
  }
  if (strcmp(type, "float") == 0) {
    errno = 0;
    float_value = strtod(value, &end);
    if (errno != 0 || end == value || *end != '\0') {
      return 1;
    }
    return yr_compiler_define_float_variable(compiler, name, float_value);
  }
  return 1;
}

static int load_defines(YR_COMPILER* compiler, const char* path) {
  FILE* file = fopen(path, "r");
  char line[4096];
  if (file == NULL) {
    perror(path);
    return 1;
  }
  while (fgets(line, sizeof(line), file) != NULL) {
    size_t length = strlen(line);
    while (length > 0 && (line[length - 1] == '\n' || line[length - 1] == '\r')) {
      line[--length] = '\0';
    }
    if (length == 0 || line[0] == '#') {
      continue;
    }
    if (define_one(compiler, line) != ERROR_SUCCESS) {
      fprintf(stderr, "define failed: %s\n", line);
      fclose(file);
      return 1;
    }
  }
  fclose(file);
  return 0;
}

static int compile_manifest(YR_COMPILER* compiler, const char* path) {
  FILE* manifest = fopen(path, "r");
  char line[8192];
  int submitted = 0;
  if (manifest == NULL) {
    perror(path);
    return 1;
  }
  while (fgets(line, sizeof(line), manifest) != NULL) {
    char* namespace_name;
    char* file_path;
    FILE* rules;
    size_t length = strlen(line);
    int added;
    int before_errors;
    while (length > 0 && (line[length - 1] == '\n' || line[length - 1] == '\r')) {
      line[--length] = '\0';
    }
    if (length == 0 || line[0] == '#') {
      continue;
    }
    namespace_name = line;
    file_path = strchr(line, '\t');
    if (file_path == NULL) {
      fprintf(stderr, "manifest line needs a tab: %s\n", line);
      fclose(manifest);
      return 1;
    }
    *file_path++ = '\0';
    rules = fopen(file_path, "r");
    if (rules == NULL) {
      perror(file_path);
      fclose(manifest);
      return 1;
    }
    before_errors = g_errors;
    added = yr_compiler_add_file(compiler, rules, namespace_name, file_path);
    fclose(rules);
    fprintf(
        stderr,
        "file namespace=%s path=%s result=%d\n",
        namespace_name,
        file_path,
        added);
    if (added != ERROR_SUCCESS && g_errors == before_errors) {
      g_errors += added;
    }
    submitted++;
  }
  fclose(manifest);
  fprintf(stderr, "submitted_files=%d\n", submitted);
  return 0;
}

int main(int argc, char** argv) {
  YR_COMPILER* compiler = NULL;
  YR_RULES* rules = NULL;
  int result;
  if (argc != 3 && argc != 4) {
    fprintf(stderr, "usage: %s <output.yarc> <manifest> [defines]\n", argv[0]);
    return 2;
  }
  if (yr_initialize() != ERROR_SUCCESS) {
    return 1;
  }
  if (yr_compiler_create(&compiler) != ERROR_SUCCESS) {
    yr_finalize();
    return 1;
  }
  yr_compiler_set_callback(compiler, on_diagnostic, NULL);
  if (argc == 4 && load_defines(compiler, argv[3]) != 0) {
    yr_compiler_destroy(compiler);
    yr_finalize();
    return 1;
  }
  if (compile_manifest(compiler, argv[2]) != 0 || g_errors != 0) {
    yr_compiler_destroy(compiler);
    yr_finalize();
    return 1;
  }
  result = yr_compiler_get_rules(compiler, &rules);
  if (result != ERROR_SUCCESS) {
    yr_compiler_destroy(compiler);
    yr_finalize();
    return 1;
  }
  fprintf(stderr, "compiled_rules=%u\n", rules->num_rules);
  result = yr_rules_save(rules, argv[1]);
  yr_rules_destroy(rules);
  yr_compiler_destroy(compiler);
  yr_finalize();
  return result == ERROR_SUCCESS ? 0 : 1;
}
