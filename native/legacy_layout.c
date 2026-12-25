/* Independent sizeof/offsetof oracle compiled with pinned historical headers. */
#include <stddef.h>
#include <stdio.h>
#include <yara.h>
#include <yara/arena.h>
#include "legacy_private_layout.h"
#define SIZE(t) printf("%s.size=%zu\n",#t,sizeof(t))
#define FIELD(t,f) printf("%s.%s=%zu\n",#t,#f,offsetof(t,f))
int main(void) {
  printf("version=%s arena=%d\n",YR_VERSION,YR_ARENA_FILE_VERSION);
  SIZE(YR_ARENA_FILE_HEADER); SIZE(YR_ARENA_FILE_BUFFER); SIZE(YR_ARENA_REF);
  SIZE(YR_RULE); FIELD(YR_RULE,flags); FIELD(YR_RULE,num_atoms); FIELD(YR_RULE,identifier);
  FIELD(YR_RULE,tags); FIELD(YR_RULE,metas); FIELD(YR_RULE,strings); FIELD(YR_RULE,ns);
  SIZE(YR_STRING); FIELD(YR_STRING,flags); FIELD(YR_STRING,idx); FIELD(YR_STRING,fixed_offset);
  FIELD(YR_STRING,rule_idx); FIELD(YR_STRING,length); FIELD(YR_STRING,string);
  FIELD(YR_STRING,chained_to); FIELD(YR_STRING,chain_gap_min); FIELD(YR_STRING,identifier);
  SIZE(YR_NAMESPACE); FIELD(YR_NAMESPACE,name); FIELD(YR_NAMESPACE,idx);
  SIZE(YR_META); FIELD(YR_META,integer); FIELD(YR_META,type); FIELD(YR_META,flags);
  SIZE(YR_EXTERNAL_VARIABLE); FIELD(YR_EXTERNAL_VARIABLE,type);
  FIELD(YR_EXTERNAL_VARIABLE,value); FIELD(YR_EXTERNAL_VARIABLE,identifier);
  SIZE(YR_AC_MATCH); FIELD(YR_AC_MATCH,forward_code); FIELD(YR_AC_MATCH,backward_code);
  return 0;
}
