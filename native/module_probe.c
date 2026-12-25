/* Controlled module lifecycle observations. Never an in-process untrusted loader. */
#include <yara.h>
#include <yara/modules.h>
#include <yara/object.h>
#include <jansson.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef YARA_COMMIT
#error Exact compiler commit is required
#endif

typedef struct { json_t* events; const char* mode; int import_count; } state_t;

static int callback(YR_SCAN_CONTEXT* ctx, int message, void* data, void* opaque) {
  state_t* state = opaque;
  json_t* event = json_object();
  json_object_set_new(event, "message", json_integer(message));
  if (message == CALLBACK_MSG_IMPORT_MODULE) {
    YR_MODULE_IMPORT* module = data;
    state->import_count++;
    json_object_set_new(event, "event", json_string("IMPORT_MODULE"));
    json_object_set_new(event, "module", json_string(module->module_name));
    if ((!strcmp(state->mode, "fail_elf") && !strcmp(module->module_name, "elf")) ||
        (!strcmp(state->mode, "stateful_pe") && !strcmp(module->module_name, "pe") && state->import_count > 3)) {
      json_object_set_new(event, "injected_error", json_true());
      json_array_append_new(state->events, event);
      return CALLBACK_ERROR;
    }
  } else if (message == CALLBACK_MSG_MODULE_IMPORTED) {
    YR_OBJECT* module = data;
    json_object_set_new(event, "event", json_string("MODULE_IMPORTED"));
    json_object_set_new(event, "module", json_string(module->identifier));
    if (!strcmp(module->identifier, "pe")) {
      int64_t value = (int64_t)YR_UNDEFINED;
      for (YR_STRUCTURE_MEMBER* member = object_as_structure(module)->members; member; member = member->next)
        if (!strcmp(member->object->identifier, "is_pe") && member->object->type == OBJECT_TYPE_INTEGER)
          value = member->object->value.i;
      json_object_set_new(event, "pe_is_pe", (uint64_t)value == YR_UNDEFINED ? json_null() : json_integer(value));
    }
  } else if (message == CALLBACK_MSG_CONSOLE_LOG) {
    json_object_set_new(event, "event", json_string("CONSOLE_LOG"));
    json_object_set_new(event, "text", json_string((const char*)data));
  } else if (message == CALLBACK_MSG_RULE_MATCHING || message == CALLBACK_MSG_RULE_NOT_MATCHING) {
    YR_RULE* rule = data;
    json_object_set_new(event, "event", json_string("RULE"));
    json_object_set_new(event, "namespace", json_string(rule->ns->name));
    json_object_set_new(event, "rule", json_string(rule->identifier));
    json_object_set_new(event, "matched", json_boolean(message == CALLBACK_MSG_RULE_MATCHING));
    json_t* strings = json_array();
    YR_STRING* string;
    yr_rule_strings_foreach(rule, string) {
      for (YR_MATCH* match = ctx->matches[string->idx].head; match; match = match->next)
        json_array_append_new(strings, json_pack("{s:s,s:I,s:i}", "identifier", string->identifier,
          "offset", (json_int_t)match->offset, "length", match->match_length));
    }
    json_object_set_new(event, "strings", strings);
  } else if (message == CALLBACK_MSG_SCAN_FINISHED) {
    json_object_set_new(event, "event", json_string("SCAN_FINISHED"));
  } else {
    json_object_set_new(event, "event", json_string("OTHER_CALLBACK"));
  }
  json_array_append_new(state->events, event);
  return CALLBACK_CONTINUE;
}

int main(int argc, char** argv) {
  if (argc != 4) return 2;
  FILE* stream = fopen(argv[2], "rb");
  if (!stream) return 3;
  if (fseek(stream, 0, SEEK_END)) return 3;
  long size = ftell(stream);
  if (size < 0 || size > 1024*1024) return 3;
  rewind(stream);
  unsigned char* sample = malloc((size_t)size + 1);
  if (!sample || fread(sample, 1, size, stream) != (size_t)size) return 3;
  fclose(stream);
  int initialized = yr_initialize();
  if (initialized != ERROR_SUCCESS) return 4;
  YR_RULES* rules = NULL;
  int loaded = yr_rules_load(argv[1], &rules);
  state_t state = {json_array(), argv[3], 0};
  int scanned = -1;
  if (loaded == ERROR_SUCCESS)
    scanned = yr_rules_scan_mem(rules, sample, size,
      SCAN_FLAGS_REPORT_RULES_MATCHING | SCAN_FLAGS_REPORT_RULES_NOT_MATCHING,
      callback, &state, 0);
  if (rules) yr_rules_destroy(rules);
  int finalized = yr_finalize();
  json_t* root = json_pack("{s:s,s:s,s:i,s:i,s:i,s:i,s:s,s:o}",
    "version", YR_VERSION, "commit", YARA_COMMIT, "initialize_error", initialized,
    "load_error", loaded, "scan_error", scanned, "finalize_error", finalized,
    "callback_mode", state.mode, "events", state.events);
  json_dumpf(root, stdout, JSON_SORT_KEYS); puts("");
  json_decref(root); free(sample);
  return 0;
}
