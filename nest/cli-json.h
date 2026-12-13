/* Shared by the daemon and both CLI clients. */
#ifndef _BIRD_CLI_JSON_H_
#define _BIRD_CLI_JSON_H_

#include <strings.h>

/* Concatenate the payloads without inserting line breaks. */
#define CLI_JSON_FRAGMENT 1100

static inline const char *
cli_json_suffix(const char *cmd)
{
  const char *pipe = strrchr(cmd, '|');
  if (!pipe || ((pipe > cmd) && (pipe[-1] == '|')))
    return NULL;

  const char *p = pipe + 1;
  p += strspn(p, " \t");
  if (!strncasecmp(p, "display", 7) && ((p[7] == ' ') || (p[7] == '\t')))
  {
    p += 7;
    p += strspn(p, " \t");
  }
  if (strncasecmp(p, "json", 4))
    return NULL;
  p += 4;
  if (p[strspn(p, " \t")])
    return NULL;

  while ((pipe > cmd) && ((pipe[-1] == ' ') || (pipe[-1] == '\t')))
    pipe--;
  return pipe;
}
#endif
