/*
 * Deterministic YARA 4.5.8 scan oracle.
 *
 * This program intentionally uses the public libyara C API and the public
 * callback structures from the pinned 4.5.8 headers. It loads only artifacts
 * explicitly supplied by the caller. Do not use it with untrusted .yarc files.
 */

#include <errno.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <jansson.h>
#include <openssl/sha.h>
#include <yara.h>
#include <yara/bitmask.h>
#include <yara/scan.h>

#ifndef YARA_COMMIT
#define YARA_COMMIT "unknown"
#endif

#define ORACLE_SCHEMA "yaradec.exact-runtime/v1"
#define MAX_INPUT_BYTES ((size_t) 1024 * 1024 * 1024)

typedef struct
{
  const uint8_t* sample;
  size_t sample_size;
  json_t* rules;
  json_t* warnings;
} callback_state_t;

static void fail(const char* message)
{
  fprintf(stderr, "exact-scanner: %s\n", message);
  exit(EXIT_FAILURE);
}

static uint8_t* read_file(const char* path, size_t* size)
{
  FILE* stream = fopen(path, "rb");
  if (stream == NULL)
  {
    fprintf(stderr, "exact-scanner: cannot open %s: %s\n", path, strerror(errno));
    exit(EXIT_FAILURE);
  }
  if (fseek(stream, 0, SEEK_END) != 0)
    fail("failed to seek input");
  long length = ftell(stream);
  if (length < 0 || (uint64_t) length > MAX_INPUT_BYTES)
    fail("input size is invalid or exceeds the 1 GiB safety bound");
  rewind(stream);
  uint8_t* data = malloc(length > 0 ? (size_t) length : 1);
  if (data == NULL)
    fail("out of memory while reading input");
  if (length > 0 && fread(data, 1, (size_t) length, stream) != (size_t) length)
    fail("short read while reading input");
  if (fclose(stream) != 0)
    fail("failed to close input");
  *size = (size_t) length;
  return data;
}

static char* hex_bytes(const uint8_t* data, size_t size)
{
  static const char digits[] = "0123456789abcdef";
  if (size > (SIZE_MAX - 1) / 2)
    fail("hex output size overflow");
  char* output = malloc(size * 2 + 1);
  if (output == NULL)
    fail("out of memory while rendering bytes");
  for (size_t i = 0; i < size; i++)
  {
    output[i * 2] = digits[data[i] >> 4];
    output[i * 2 + 1] = digits[data[i] & 0x0f];
  }
  output[size * 2] = '\0';
  return output;
}

static char* sha256_hex(const uint8_t* data, size_t size)
{
  uint8_t digest[SHA256_DIGEST_LENGTH];
  SHA256(data, size, digest);
  return hex_bytes(digest, sizeof(digest));
}

static int compare_json_strings(const json_t* left, const json_t* right, const char* key)
{
  const char* a = json_string_value(json_object_get(left, key));
  const char* b = json_string_value(json_object_get(right, key));
  if (a == NULL)
    a = "";
  if (b == NULL)
    b = "";
  return strcmp(a, b);
}

static int compare_occurrence(const void* left, const void* right)
{
  const json_t* a = *(json_t* const*) left;
  const json_t* b = *(json_t* const*) right;
  const char* keys[] = {"base", "offset", "length", "xor_key"};
  for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++)
  {
    json_int_t av = json_integer_value(json_object_get(a, keys[i]));
    json_int_t bv = json_integer_value(json_object_get(b, keys[i]));
    if (av < bv)
      return -1;
    if (av > bv)
      return 1;
  }
  return compare_json_strings(a, b, "matched_bytes_hex");
}

static int compare_string(const void* left, const void* right)
{
  const json_t* a = *(json_t* const*) left;
  const json_t* b = *(json_t* const*) right;
  int result = compare_json_strings(a, b, "identifier");
  if (result != 0)
    return result;
  json_int_t av = json_integer_value(json_object_get(a, "index"));
  json_int_t bv = json_integer_value(json_object_get(b, "index"));
  return (av > bv) - (av < bv);
}

static int compare_rule(const void* left, const void* right)
{
  const json_t* a = *(json_t* const*) left;
  const json_t* b = *(json_t* const*) right;
  int result = compare_json_strings(a, b, "namespace");
  if (result != 0)
    return result;
  return compare_json_strings(a, b, "identifier");
}

static void sort_array(json_t* array, int (*compare)(const void*, const void*))
{
  size_t count = json_array_size(array);
  if (count < 2)
    return;
  json_t** values = calloc(count, sizeof(*values));
  if (values == NULL)
    fail("out of memory while sorting output");
  for (size_t i = 0; i < count; i++)
  {
    values[i] = json_array_get(array, i);
    json_incref(values[i]);
  }
  qsort(values, count, sizeof(*values), compare);
  json_array_clear(array);
  for (size_t i = 0; i < count; i++)
    json_array_append_new(array, values[i]);
  free(values);
}

static json_t* occurrence_json(
    const callback_state_t* state,
    const YR_MATCH* match)
{
  uint64_t base = match->base < 0 ? 0 : (uint64_t) match->base;
  uint64_t offset = match->offset < 0 ? 0 : (uint64_t) match->offset;
  uint64_t start = base + offset;
  size_t length = match->match_length < 0 ? 0 : (size_t) match->match_length;
  const uint8_t* bytes = match->data;
  size_t bytes_length = match->data_length < 0 ? 0 : (size_t) match->data_length;
  bool complete = false;
  if (start >= base && start <= state->sample_size && length <= state->sample_size - start)
  {
    bytes = state->sample + start;
    bytes_length = length;
    complete = true;
  }
  char* rendered = hex_bytes(bytes, bytes_length);
#ifdef YARADEC_LEGACY_420
  /* 4.2.0 does not retain this field. Null means unavailable, never key zero. */
  json_t* xor_key = json_null();
#else
  json_t* xor_key = json_integer(match->xor_key);
#endif
  json_t* result = json_pack(
      "{s:I,s:I,s:i,s:i,s:s,s:b,s:o,s:b}",
      "base", (json_int_t) match->base,
      "offset", (json_int_t) match->offset,
      "length", match->match_length,
      "callback_data_length", match->data_length,
      "matched_bytes_hex", rendered,
      "matched_bytes_complete", complete,
      "xor_key", xor_key,
      "private_match", match->is_private);
  free(rendered);
  return result;
}

static json_t* string_json(
    const callback_state_t* state,
    const YR_SCAN_CONTEXT* context,
    const YR_STRING* string)
{
  json_t* occurrences = json_array();
  for (YR_MATCH* match = context->matches[string->idx].head; match != NULL;
       match = match->next)
  {
    json_array_append_new(occurrences, occurrence_json(state, match));
  }
  sort_array(occurrences, compare_occurrence);
  return json_pack(
      "{s:s,s:i,s:b,s:b,s:o}",
      "identifier", string->identifier,
      "index", string->idx,
      "anonymous", STRING_IS_ANONYMOUS(string),
      "private", STRING_IS_PRIVATE(string),
      "occurrences", occurrences);
}

static void capture_scan(const YR_SCAN_CONTEXT* context, callback_state_t* state)
{
  YR_RULE* rule;
  size_t rule_index = 0;
  yr_rules_foreach(context->rules, rule)
  {
    bool matched = yr_bitmask_is_set(context->rule_matches_flags, rule_index) &&
                   yr_bitmask_is_not_set(
                       context->ns_unsatisfied_flags, rule->ns->idx);
    json_t* strings = json_array();
    YR_STRING* string;
    yr_rule_strings_foreach(rule, string)
    {
      json_array_append_new(strings, string_json(state, context, string));
    }
    sort_array(strings, compare_string);
    json_t* item = json_pack(
        "{s:s,s:s,s:b,s:b,s:b,s:o}",
        "namespace", rule->ns->name,
        "identifier", rule->identifier,
        "private", RULE_IS_PRIVATE(rule),
        "matched", matched,
        "reported_by_standard_callback", !RULE_IS_PRIVATE(rule),
        "strings", strings);
    json_array_append_new(state->rules, item);
    rule_index++;
  }
  sort_array(state->rules, compare_rule);
}

static int scan_callback(
    YR_SCAN_CONTEXT* context,
    int message,
    void* message_data,
    void* user_data)
{
  callback_state_t* state = user_data;
  if (message == CALLBACK_MSG_SCAN_FINISHED)
    capture_scan(context, state);
  else if (message == CALLBACK_MSG_TOO_MANY_MATCHES)
  {
    YR_STRING* string = message_data;
    json_array_append_new(
        state->warnings,
        json_pack(
            "{s:s,s:s}",
            "type", "too_many_matches",
            "string_identifier", string != NULL ? string->identifier : ""));
  }
#ifdef CALLBACK_MSG_TOO_SLOW_SCANNING
  else if (message == CALLBACK_MSG_TOO_SLOW_SCANNING)
  {
    json_array_append_new(
        state->warnings, json_pack("{s:s}", "type", "too_slow_scanning"));
  }
#endif
  return CALLBACK_CONTINUE;
}

static json_t* scan_sample(YR_RULES* rules, const char* path)
{
  size_t sample_size = 0;
  uint8_t* sample = read_file(path, &sample_size);
  char* digest = sha256_hex(sample, sample_size);
  json_t* rules_json = json_array();
  json_t* warnings = json_array();
  callback_state_t state = {
      .sample = sample,
      .sample_size = sample_size,
      .rules = rules_json,
      .warnings = warnings,
  };
  int flags = SCAN_FLAGS_REPORT_RULES_MATCHING |
              SCAN_FLAGS_REPORT_RULES_NOT_MATCHING;
  int result = yr_rules_scan_mem(
      rules, sample, sample_size, flags, scan_callback, &state, 0);
  json_t* errors = json_array();
  if (result != ERROR_SUCCESS)
  {
    json_array_append_new(
        errors,
        json_pack(
            "{s:s,s:i,s:s}",
            "type", "libyara_scan_error",
            "code", result,
            "message", "libyara returned a non-success error code"));
  }
  json_t* output = json_pack(
      "{s:s,s:s,s:I,s:o,s:o,s:o}",
      "sample_path", path,
      "sample_sha256", digest,
      "sample_size", (json_int_t) sample_size,
      "rules", rules_json,
      "warnings", warnings,
      "errors", errors);
  free(digest);
  free(sample);
  return output;
}

static char* public_observable_fingerprint(const json_t* sample)
{
  json_t* public_rules = json_array();
  const json_t* rules = json_object_get(sample, "rules");
  size_t rule_index;
  json_t* rule;
  json_array_foreach(rules, rule_index, rule)
  {
    if (json_is_true(json_object_get(rule, "private")) ||
        !json_is_true(json_object_get(rule, "matched")))
      continue;
    json_t* public_strings = json_array();
    json_t* strings = json_object_get(rule, "strings");
    size_t string_index;
    json_t* string;
    json_array_foreach(strings, string_index, string)
    {
      json_t* source_occurrences = json_object_get(string, "occurrences");
      if (json_is_true(json_object_get(string, "private")) ||
          json_array_size(source_occurrences) == 0)
        continue;
      json_t* occurrences = json_array();
      size_t occurrence_index;
      json_t* occurrence;
      json_array_foreach(source_occurrences, occurrence_index, occurrence)
      {
        json_array_append_new(
            occurrences,
            json_pack(
                "{s:I,s:i,s:s}",
                "offset", json_integer_value(json_object_get(occurrence, "offset")),
                "length", (int) json_integer_value(json_object_get(occurrence, "length")),
                "data_hex", json_string_value(
                    json_object_get(occurrence, "matched_bytes_hex"))));
      }
      json_array_append_new(
          public_strings,
          json_pack(
              "{s:s,s:o}",
              "identifier", json_string_value(json_object_get(string, "identifier")),
              "occurrences", occurrences));
    }
    json_array_append_new(
        public_rules,
        json_pack(
            "{s:s,s:s,s:o}",
            "namespace", json_string_value(json_object_get(rule, "namespace")),
            "identifier", json_string_value(json_object_get(rule, "identifier")),
            "strings", public_strings));
  }
  char* canonical = json_dumps(public_rules, JSON_COMPACT | JSON_SORT_KEYS);
  json_decref(public_rules);
  if (canonical == NULL)
    fail("failed to serialize public observables");
  char* digest = sha256_hex((const uint8_t*) canonical, strlen(canonical));
  free(canonical);
  return digest;
}

static void define_external(YR_RULES* rules, json_t* externals, const char* definition)
{
  const char* separator = strchr(definition, '=');
  if (separator == NULL || separator == definition)
    fail("--define requires NAME=VALUE");
  size_t name_length = (size_t) (separator - definition);
  char* name = malloc(name_length + 1);
  if (name == NULL)
    fail("out of memory while parsing external");
  memcpy(name, definition, name_length);
  name[name_length] = '\0';
  const char* value = separator + 1;
  int result;
  json_t* record;
  if (strcmp(value, "true") == 0 || strcmp(value, "false") == 0)
  {
    int boolean = strcmp(value, "true") == 0;
    result = yr_rules_define_boolean_variable(rules, name, boolean);
    record = json_pack("{s:s,s:b}", "type", "boolean", "value", boolean);
  }
  else
  {
    char* end = NULL;
    errno = 0;
    int64_t integer = strtoll(value, &end, 0);
    if (errno == 0 && end != value && *end == '\0')
    {
      result = yr_rules_define_integer_variable(rules, name, integer);
      record = json_pack("{s:s,s:I}", "type", "integer", "value", integer);
    }
    else
    {
      errno = 0;
      end = NULL;
      double floating = strtod(value, &end);
      if (errno == 0 && end != value && *end == '\0')
      {
        result = yr_rules_define_float_variable(rules, name, floating);
        record = json_pack("{s:s,s:f}", "type", "float", "value", floating);
      }
      else
      {
        result = yr_rules_define_string_variable(rules, name, value);
        record = json_pack("{s:s,s:s}", "type", "string", "value", value);
      }
    }
  }
  if (result != ERROR_SUCCESS)
  {
    fprintf(
        stderr,
        "exact-scanner: cannot define external %s (libyara error %d)\n",
        name,
        result);
    exit(EXIT_FAILURE);
  }
  json_object_set_new(externals, name, record);
  free(name);
}

static void usage(void)
{
  fprintf(
      stderr,
      "usage: exact-scanner --rules FILE [--candidate FILE] "
      "[--define NAME=VALUE] SAMPLE...\n");
  exit(EXIT_FAILURE);
}

static YR_RULES* load_rules(const char* path)
{
  YR_RULES* rules = NULL;
  int result = yr_rules_load(path, &rules);
  if (result != ERROR_SUCCESS)
  {
    fprintf(
        stderr,
        "exact-scanner: cannot load rules %s (libyara error %d)\n",
        path,
        result);
    exit(EXIT_FAILURE);
  }
  return rules;
}

static char* file_sha256(const char* path)
{
  size_t size = 0;
  uint8_t* bytes = read_file(path, &size);
  char* digest = sha256_hex(bytes, size);
  free(bytes);
  return digest;
}

int main(int argc, char** argv)
{
  const char* rules_path = NULL;
  const char* candidate_path = NULL;
  const char** samples = calloc((size_t) argc, sizeof(*samples));
  const char** definitions = calloc((size_t) argc, sizeof(*definitions));
  if (samples == NULL || definitions == NULL)
    fail("out of memory while parsing arguments");
  size_t sample_count = 0;
  size_t definition_count = 0;
  for (int i = 1; i < argc; i++)
  {
    if (strcmp(argv[i], "--rules") == 0 && i + 1 < argc)
      rules_path = argv[++i];
    else if (strcmp(argv[i], "--candidate") == 0 && i + 1 < argc)
      candidate_path = argv[++i];
    else if (strcmp(argv[i], "--define") == 0 && i + 1 < argc)
      definitions[definition_count++] = argv[++i];
    else if (argv[i][0] == '-')
      usage();
    else
      samples[sample_count++] = argv[i];
  }
  if (rules_path == NULL || sample_count == 0)
    usage();

  if (yr_initialize() != ERROR_SUCCESS)
    fail("yr_initialize failed");
  YR_RULES* rules = load_rules(rules_path);
  YR_RULES* candidate = candidate_path != NULL ? load_rules(candidate_path) : NULL;
  json_t* externals = json_object();
  for (size_t i = 0; i < definition_count; i++)
  {
    define_external(rules, externals, definitions[i]);
    if (candidate != NULL)
    {
      json_t* ignored = json_object();
      define_external(candidate, ignored, definitions[i]);
      json_decref(ignored);
    }
  }

  char* rules_digest = file_sha256(rules_path);

  json_t* engine = json_pack(
      "{s:s,s:s,s:s,s:i,s:s}",
      "name", "libyara",
      "version", YR_VERSION,
      "commit", YARA_COMMIT,
      "arena_file_version", YR_ARENA_FILE_VERSION,
      "api", "yr_rules_scan_mem");
  json_t* settings = json_pack(
      "{s:b,s:b,s:i,s:[s,s]}",
      "fast_mode", false,
      "process_memory", false,
      "timeout_seconds", 0,
      "flags", "REPORT_RULES_MATCHING", "REPORT_RULES_NOT_MATCHING");
  json_t* root;
  if (candidate == NULL)
  {
    json_t* sample_results = json_array();
    for (size_t i = 0; i < sample_count; i++)
      json_array_append_new(sample_results, scan_sample(rules, samples[i]));
    root = json_pack(
        "{s:s,s:o,s:s,s:s,s:o,s:o,s:o}",
        "schema", ORACLE_SCHEMA,
        "engine", engine,
        "rules_path", rules_path,
        "rules_sha256", rules_digest,
        "settings", settings,
        "externals", externals,
        "samples", sample_results);
  }
  else
  {
    json_t* disagreements = json_array();
    size_t agreed = 0;
    size_t scan_errors = 0;
    size_t warnings = 0;
    json_t* original_fingerprints = json_array();
    json_t* candidate_fingerprints = json_array();
    for (size_t i = 0; i < sample_count; i++)
    {
      json_t* left = scan_sample(rules, samples[i]);
      json_t* right = scan_sample(candidate, samples[i]);
      char* left_fingerprint = public_observable_fingerprint(left);
      char* right_fingerprint = public_observable_fingerprint(right);
      json_array_append_new(original_fingerprints, json_string(left_fingerprint));
      json_array_append_new(candidate_fingerprints, json_string(right_fingerprint));
      free(left_fingerprint);
      free(right_fingerprint);
      scan_errors += json_array_size(json_object_get(left, "errors"));
      scan_errors += json_array_size(json_object_get(right, "errors"));
      warnings += json_array_size(json_object_get(left, "warnings"));
      warnings += json_array_size(json_object_get(right, "warnings"));
      if (json_equal(
              json_object_get(left, "rules"), json_object_get(right, "rules")))
      {
        agreed++;
      }
      else
      {
        json_array_append_new(
            disagreements,
            json_pack(
                "{s:i,s:o,s:o}",
                "sample_index", (int) i,
                "original", left,
                "candidate", right));
        left = NULL;
        right = NULL;
      }
      json_decref(left);
      json_decref(right);
    }
    char* candidate_digest = file_sha256(candidate_path);
    json_t* comparison = json_pack(
        "{s:i,s:i,s:f,s:i,s:i,s:o,s:o,s:o,s:b,s:s}",
        "samples", (int) sample_count,
        "agreed", (int) agreed,
        "agreement_rate", sample_count > 0 ? (double) agreed / sample_count : 0.0,
        "scan_errors", (int) scan_errors,
        "warnings", (int) warnings,
        "disagreements", disagreements,
        "original_public_observable_sha256", original_fingerprints,
        "candidate_public_observable_sha256", candidate_fingerprints,
        "formal_equivalence", false,
        "comparison_scope", "complete deterministic native records");
    root = json_pack(
        "{s:s,s:o,s:s,s:s,s:s,s:s,s:o,s:o,s:o}",
        "schema", "yaradec.exact-runtime-comparison/v1",
        "engine", engine,
        "original_rules_path", rules_path,
        "original_rules_sha256", rules_digest,
        "candidate_rules_path", candidate_path,
        "candidate_rules_sha256", candidate_digest,
        "settings", settings,
        "externals", externals,
        "comparison", comparison);
    free(candidate_digest);
  }
  free(rules_digest);
  if (json_dumpf(root, stdout, JSON_INDENT(2) | JSON_SORT_KEYS) != 0)
    fail("failed to write JSON output");
  fputc('\n', stdout);
  json_decref(root);
  yr_rules_destroy(rules);
  if (candidate != NULL)
    yr_rules_destroy(candidate);
  yr_finalize();
  free(samples);
  free(definitions);
  return EXIT_SUCCESS;
}
