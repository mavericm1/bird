/*
 *	BIRD Internet Routing Daemon -- Command-Line Interface
 *
 *	(c) 1999--2000 Martin Mares <mj@ucw.cz>
 *
 *	Can be freely distributed and used under the terms of the GNU GPL.
 */

/**
 * DOC: Command line interface
 *
 * This module takes care of the BIRD's command-line interface (CLI).
 * The CLI exists to provide a way to control BIRD remotely and to inspect
 * its status. It uses a very simple textual protocol over a stream
 * connection provided by the platform dependent code (on UNIX systems,
 * it's a UNIX domain socket).
 *
 * Each session of the CLI consists of a sequence of request and replies,
 * slightly resembling the FTP and SMTP protocols.
 * Requests are commands encoded as a single line of text, replies are
 * sequences of lines starting with a four-digit code followed by either
 * a space (if it's the last line of the reply) or a minus sign (when the
 * reply is going to continue with the next line), the rest of the line
 * contains a textual message semantics of which depends on the numeric
 * code. If a reply line has the same code as the previous one and it's
 * a continuation line, the whole prefix can be replaced by a single
 * white space character.
 *
 * Reply codes starting with 0 stand for `action successfully completed' messages,
 * 1 means `table entry', 8 `runtime error' and 9 `syntax error'.
 *
 * Each CLI session is internally represented by a &cli structure and a
 * resource pool containing all resources associated with the connection,
 * so that it can be easily freed whenever the connection gets closed, not depending
 * on the current state of command processing.
 *
 * The CLI commands are declared as a part of the configuration grammar
 * by using the |CF_CLI| macro. When a command is received, it is processed
 * by the same lexical analyzer and parser as used for the configuration, but
 * it's switched to a special mode by prepending a fake token to the text,
 * so that it uses only the CLI command rules. Then the parser invokes
 * an execution routine corresponding to the command, which either constructs
 * the whole reply and returns it back or (in case it expects the reply will be long)
 * it prints a partial reply and asks the CLI module (using the @cont hook)
 * to call it again when the output is transferred to the user.
 *
 * The @this_cli variable points to a &cli structure of the session being
 * currently parsed, but it's of course available only in command handlers
 * not entered using the @cont hook.
 *
 * TX buffer management works as follows: At cli.tx_buf there is a
 * list of TX buffers (struct cli_out), cli.tx_write is the buffer
 * currently used by the producer (cli_printf(), cli_alloc_out()) and
 * cli.tx_pos is the buffer currently used by the consumer
 * (cli_write(), in system dependent code). The producer uses
 * cli_out.wpos ptr as the current write position and the consumer
 * uses cli_out.outpos ptr as the current read position. When the
 * producer produces something, it calls cli_write_trigger(). If there
 * is not enough space in the current buffer, the producer allocates
 * the new one. When the consumer processes everything in the buffer
 * queue, it calls cli_written(), tha frees all buffers (except the
 * first one) and schedules cli.event .
 *
 */

#include "nest/bird.h"
#include "nest/cli.h"
#include "conf/conf.h"
#include "lib/string.h"
#include "nest/cli-json.h"

pool *cli_pool;

static byte *
cli_alloc_out(cli *c, int size)
{
  struct cli_out *o;

  if (!(o = c->tx_write) || o->wpos + size > o->end)
    {
      if (!o && c->tx_buf)
	o = c->tx_buf;
      else
	{
	  o = mb_alloc(c->pool, sizeof(struct cli_out) + CLI_TX_BUF_SIZE);
	  if (c->tx_write)
	    c->tx_write->next = o;
	  else
	    c->tx_buf = o;
	  o->wpos = o->outpos = o->buf;
	  o->end = o->buf + CLI_TX_BUF_SIZE;
	}
      c->tx_write = o;
      if (!c->tx_pos)
	c->tx_pos = o;
      o->next = NULL;
    }
  o->wpos += size;
  return o->wpos - size;
}

/* Keep only one fragment and the nesting stack across CLI continuations.
 * Every fragment has an explicit code, even when it repeats. */
struct cli_json {
  char data[CLI_MSG_SIZE];
  uint used, depth;
  char close[16];
  int comma, lines;
};

static void
json_flush(cli *c, int code)
{
  struct cli_json *j = c->json;
  byte *p = cli_alloc_out(c, j->used + 6);
  bsprintf(p, "%04d%c", code < 0 ? -code : code, code < 0 ? '-' : ' ');
  memcpy(p + 5, j->data, j->used);
  p[5 + j->used] = '\n';
  j->used = 0;
}

static void
json_put(cli *c, const char *s, uint n)
{
  struct cli_json *j = c->json;
  while (n)
  {
    uint count = MIN(n, sizeof(j->data) - j->used);
    memcpy(j->data + j->used, s, count);
    j->used += count;
    s += count;
    n -= count;
    if (j->used == sizeof(j->data))
      json_flush(c, -CLI_JSON_FRAGMENT);
  }
}

void
cli_json_string_part(cli *c, const char *value)
{
  const unsigned char *p = (const unsigned char *) value;
  while (*p)
  {
    const unsigned char *start = p;
    while ((*p >= 32) && (*p < 128) && (*p != '"') && (*p != '\\'))
      p++;
    if (p > start)
      json_put(c, (const char *) start, p - start);
    if (!*p)
      break;

    /* Preserve valid UTF-8; escape arbitrary bytes in names and log text. */
    uint n = (*p >= 0xc2 && *p <= 0xdf) ? 2 :
      (*p >= 0xe0 && *p <= 0xef) ? 3 : (*p >= 0xf0 && *p <= 0xf4) ? 4 : 0;
    for (uint i = 1; i < n; i++)
      if ((p[i] & 0xc0) != 0x80)
        n = 0;
    if (n && !((*p == 0xe0 && p[1] < 0xa0) || (*p == 0xed && p[1] >= 0xa0) ||
               (*p == 0xf0 && p[1] < 0x90) || (*p == 0xf4 && p[1] >= 0x90)))
    {
      json_put(c, (const char *) p, n);
      p += n;
    }
    else
    {
      const char *esc = NULL;
      switch (*p)
      {
      case '"':  esc = "\\\""; break;
      case '\\': esc = "\\\\"; break;
      case '\b': esc = "\\b";  break;
      case '\f': esc = "\\f";  break;
      case '\n': esc = "\\n";  break;
      case '\r': esc = "\\r";  break;
      case '\t': esc = "\\t";  break;
      }
      if (esc)
      {
        json_put(c, esc, 2);
        p++;
      }
      else
      {
        char uesc[7];
        bsprintf(uesc, "\\u%04x", *p++);
        json_put(c, uesc, 6);
      }
    }
  }
}

static void
json_key(cli *c, const char *key)
{
  struct cli_json *j = c->json;
  ASSERT(!j->depth || (!!key == (j->close[j->depth-1] == '}')));
  if (j->comma)
    json_put(c, ",", 1);
  if (key)
  {
    json_put(c, "\"", 1);
    cli_json_string_part(c, key);
    json_put(c, "\":", 2);
  }
  j->comma = 1;
}

static void
json_open(cli *c, const char *key, char open, char close)
{
  struct cli_json *j = c->json;
  ASSERT(j->depth < ARRAY_SIZE(j->close));
  json_key(c, key);
  json_put(c, &open, 1);
  j->close[j->depth++] = close;
  j->comma = 0;
}

void cli_json_object(cli *c, const char *key) { json_open(c, key, '{', '}'); }
void cli_json_array(cli *c, const char *key) { json_open(c, key, '[', ']'); }

void
cli_json_close(cli *c)
{
  struct cli_json *j = c->json;
  ASSERT(j->depth);
  json_put(c, &j->close[--j->depth], 1);
  j->comma = 1;
}

void
cli_json_string_start(cli *c, const char *key)
{
  json_key(c, key);
  json_put(c, "\"", 1);
}

void cli_json_string_end(cli *c) { json_put(c, "\"", 1); }

void
cli_json_string(cli *c, const char *key, const char *value)
{
  cli_json_string_start(c, key);
  cli_json_string_part(c, value ?: "");
  cli_json_string_end(c);
}

void
cli_json_fmt(cli *c, const char *key, const char *fmt, ...)
{
  byte buf[CLI_MSG_SIZE];
  va_list args;

  va_start(args, fmt);
  if (bvsnprintf(buf, sizeof(buf), fmt, args) < 0)
    bsnprintf(buf, sizeof(buf), "%s", "<overflow>");
  va_end(args);

  cli_json_string(c, key, buf);
}

void
cli_json_uint(cli *c, const char *key, u64 value)
{
  char buf[24], *p = buf + sizeof(buf);

  json_key(c, key);
  do
  {
    *--p = '0' + (value % 10);
    value /= 10;
  } while (value);
  json_put(c, p, (buf + sizeof(buf)) - p);
}

void
cli_json_int(cli *c, const char *key, s64 value)
{
  char buf[24], *p = buf + sizeof(buf);
  u64 mag = (value < 0) ? (u64) -(value + 1) + 1 : (u64) value;

  json_key(c, key);
  do
  {
    *--p = '0' + (mag % 10);
    mag /= 10;
  } while (mag);
  if (value < 0)
    *--p = '-';
  json_put(c, p, (buf + sizeof(buf)) - p);
}

void
cli_json_bool(cli *c, const char *key, int value)
{
  json_key(c, key);
  json_put(c, value ? "true" : "false", value ? 4 : 5);
}

void
cli_json_null(cli *c, const char *key)
{
  json_key(c, key);
  json_put(c, "null", 4);
}

int
cli_json_depth(cli *c)
{
  return c->json ? (int) c->json->depth : 0;
}

static void
cli_json_reply(cli *c, int code, const char *text)
{
  struct cli_json *j = c->json;
  if (code < 0)
  {
    if (!j->lines)
    {
      cli_json_array(c, "lines");
      j->lines = 1;
    }
    cli_json_object(c, NULL);
    cli_json_uint(c, "code", -code);
    cli_json_string(c, "text", text);
    cli_json_close(c);
    return;
  }

  /* Also finish a partial table on interruption or reconfiguration. */
  while (j->depth > 1)
    cli_json_close(c);
  cli_json_bool(c, "ok", code < 8000);
  cli_json_string(c, "message", *text ? text : (code < 8000 ? "OK" : "Error"));
  if (j->used)
    json_flush(c, -CLI_JSON_FRAGMENT);
  cli_json_close(c);
  json_flush(c, code);
  c->last_reply = 0;
  c->json = NULL;
}

/* Store a message into the async ring buffer; cli_event() delivers it
 * to the client later, once no JSON document is in progress. */
static void
cli_ring_store(cli *c, const byte *msg, unsigned len)
{
  unsigned free, i, l;

  if (!c->ring_buf)
    return;
  if (c->ring_read <= c->ring_write)
    free = (c->ring_end - c->ring_buf) - (c->ring_write - c->ring_read + 1);
  else
    free = c->ring_read - c->ring_write - 1;
  if (len > free)
    {
      c->ring_overflow++;
      return;
    }
  if (c->ring_read == c->ring_write)
    ev_schedule(c->event);
  l = len;
  while (l)
    {
      if (c->ring_read <= c->ring_write)
	i = c->ring_end - c->ring_write;
      else
	i = c->ring_read - c->ring_write;
      if (i > l)
	i = l;
      memcpy(c->ring_write, msg, i);
      msg += i;
      l -= i;
      c->ring_write += i;
      if (c->ring_write == c->ring_end)
	c->ring_write = c->ring_buf;
    }
}

/**
 * cli_printf - send reply to a CLI connection
 * @c: CLI connection
 * @code: numeric code of the reply, negative for continuation lines
 * @msg: a printf()-like formatting string.
 *
 * This function send a single line of reply to a given CLI connection.
 * In works in all aspects like bsprintf() except that it automatically
 * prepends the reply line prefix.
 *
 * Please note that if the connection can be already busy sending some
 * data in which case cli_printf() stores the output to a temporary buffer,
 * so please avoid sending a large batch of replies without waiting
 * for the buffers to be flushed.
 *
 * If you want to write to the current CLI output, you can use the cli_msg()
 * macro instead.
 */
void
cli_vprintf(cli *c, int code, const char *msg, va_list args)
{
  byte buf[CLI_LINE_SIZE];
  int cd = code;
  int errcode;
  int size, cnt;

  if (c->json)
  {
    if (bvsnprintf(buf, sizeof(buf), msg, args) < 0)
    {
      bsnprintf(buf, sizeof(buf), "%s", "<line overflow>");
      code = code < 0 ? -8000 : 8000;
    }
    if (code == CLI_ASYNC_CODE)
    {
      /* Defer the notification until the document is complete,
       * so that it cannot pollute the JSON stream. */
      cli_ring_store(c, buf, strlen((char *) buf) + 1);
      return;
    }
    cli_json_reply(c, code, buf);
    return;
  }

  if (cd < 0)
    {
      cd = -cd;
      if (cd == c->last_reply)
	size = bsprintf(buf, " ");
      else
	size = bsprintf(buf, "%04d-", cd);
      errcode = -8000;
    }
  else if (cd == CLI_ASYNC_CODE)
    {
      size = 1; buf[0] = '+';
      errcode = cd;
    }
  else
    {
      size = bsprintf(buf, "%04d ", cd);
      errcode = 8000;
      cd = 0;	/* Final message - no more continuation lines */
    }

  c->last_reply = cd;
  cnt = bvsnprintf(buf+size, sizeof(buf)-size-1, msg, args);
  if (cnt < 0)
    {
      cli_printf(c, errcode, "<line overflow>");
      return;
    }
  size += cnt;
  buf[size++] = '\n';
  memcpy(cli_alloc_out(c, size), buf, size);
}

static void
cli_copy_message(cli *c)
{
  byte *p, *q;
  uint cnt = 2;

  if (c->ring_overflow)
    {
      byte buf[64];
      int n = bsprintf(buf, "<%d messages lost>\n", c->ring_overflow);
      c->ring_overflow = 0;
      memcpy(cli_alloc_out(c, n), buf, n);
    }
  p = c->ring_read;
  while (*p)
    {
      cnt++;
      p++;
      if (p == c->ring_end)
	p = c->ring_buf;
      ASSERT(p != c->ring_write);
    }
  c->async_msg_size += cnt;
  q = cli_alloc_out(c, cnt);
  *q++ = '+';
  p = c->ring_read;
  do
    {
      *q = *p++;
      if (p == c->ring_end)
	p = c->ring_buf;
    }
  while (*q++);
  c->ring_read = p;
  q[-1] = '\n';
}

static void
cli_hello(cli *c)
{
  cli_printf(c, 1, "BIRD " BIRD_VERSION " ready.");
  c->cont = NULL;
}

static void
cli_free_out(cli *c)
{
  struct cli_out *o, *p;

  if (o = c->tx_buf)
    {
      o->wpos = o->outpos = o->buf;
      while (p = o->next)
	{
	  o->next = p->next;
	  mb_free(p);
	}
    }
  c->tx_write = c->tx_pos = NULL;
  c->async_msg_size = 0;
}

void
cli_written(cli *c)
{
  cli_free_out(c);
  ev_schedule(c->event);
}


static byte *cli_rh_pos;
static uint cli_rh_len;
static int cli_rh_trick_flag;
struct cli *this_cli;

static int
cli_cmd_read_hook(byte *buf, uint max, UNUSED int fd)
{
  if (!cli_rh_trick_flag)
    {
      cli_rh_trick_flag = 1;
      buf[0] = '!';
      return 1;
    }
  if (max > cli_rh_len)
    max = cli_rh_len;
  memcpy(buf, cli_rh_pos, max);
  cli_rh_pos += max;
  cli_rh_len -= max;
  return max;
}

static void
cli_command(struct cli *c)
{
  struct config f;
  int res;

  if (config->cli_debug > 1)
    log(L_TRACE "CLI: %s", c->rx_buf);
  bzero(&f, sizeof(f));
  f.mem = c->parser_pool;
  f.pool = rp_new(c->pool, "Config");
  init_list(&f.symbols);
  cf_read_hook = cli_cmd_read_hook;
  cli_rh_pos = c->rx_buf;
  cli_rh_len = strlen(c->rx_buf);
  cli_rh_trick_flag = 0;
  this_cli = c;
  lp_flush(c->parser_pool);
  c->json = NULL;		/* Previous command must have closed its document */
  const char *suffix = cli_json_suffix(c->rx_buf);
  if (suffix)
  {
    cli_rh_len = suffix - (const char *) c->rx_buf;
    c->rx_buf[cli_rh_len] = 0;
    c->json = lp_allocz(c->parser_pool, sizeof(struct cli_json));
    cli_json_object(c, NULL);
    cli_json_string(c, "command", c->rx_buf);
  }
  res = cli_parse(&f);
  if (!res)
    cli_printf(c, 9001, "%s", f.err_msg);

  config_free(&f);
}

static void
cli_event(void *data)
{
  cli *c = data;
  int err;

  /* Defer log echo until the document is complete. */
  while (!c->json && c->ring_read != c->ring_write &&
      c->async_msg_size < CLI_MAX_ASYNC_QUEUE)
    cli_copy_message(c);

  if (c->tx_pos)
    ;
  else if (c->cont)
    c->cont(c);
  else
    {
      err = cli_get_command(c);
      if (!err)
	return;
      if (err < 0)
	cli_printf(c, 9000, "Command too long");
      else
	cli_command(c);
    }

  cli_write_trigger(c);
}

cli *
cli_new(void *priv, struct cli_config *cf)
{
  pool *p = rp_new(cli_pool, "CLI");
  cli *c = mb_alloc(p, sizeof(cli));

  bzero(c, sizeof(cli));
  c->pool = p;
  c->priv = priv;
  c->event = ev_new(p);
  c->event->hook = cli_event;
  c->event->data = c;
  c->cont = cli_hello;
  c->parser_pool = lp_new_default(c->pool);
  c->show_pool = lp_new_default(c->pool);
  c->rx_buf = mb_alloc(c->pool, CLI_RX_BUF_SIZE);

  if (cf->restricted)
    c->restricted = 1;

  ev_schedule(c->event);
  return c;
}

void
cli_kick(cli *c)
{
  if (!c->cont && !c->tx_pos)
    ev_schedule(c->event);
}

static list cli_log_hooks;
static int cli_log_inited;

void
cli_set_log_echo(cli *c, uint mask, uint size)
{
  if (c->ring_buf)
    {
      mb_free(c->ring_buf);
      c->ring_buf = c->ring_end = c->ring_read = c->ring_write = NULL;
      rem_node(&c->n);
    }
  c->log_mask = mask;
  if (mask && size)
    {
      c->ring_buf = mb_alloc(c->pool, size);
      c->ring_end = c->ring_buf + size;
      c->ring_read = c->ring_write = c->ring_buf;
      add_tail(&cli_log_hooks, &c->n);
      c->log_threshold = size / 8;
    }
  c->ring_overflow = 0;
}

void
cli_echo(uint class, byte *msg)
{
  unsigned len, free, i, l;
  cli *c;
  byte *m;

  if (!cli_log_inited || EMPTY_LIST(cli_log_hooks))
    return;
  len = strlen(msg) + 1;
  WALK_LIST(c, cli_log_hooks)
    {
      if (!(c->log_mask & (1 << class)))
	continue;
      if (c->ring_read <= c->ring_write)
	free = (c->ring_end - c->ring_buf) - (c->ring_write - c->ring_read + 1);
      else
	free = c->ring_read - c->ring_write - 1;
      if ((len > free) ||
	  (free < c->log_threshold && class < (unsigned) L_INFO[0]))
	{
	  c->ring_overflow++;
	  continue;
	}
      if (c->ring_read == c->ring_write)
	ev_schedule(c->event);
      m = msg;
      l = len;
      while (l)
	{
	  if (c->ring_read <= c->ring_write)
	    i = c->ring_end - c->ring_write;
	  else
	    i = c->ring_read - c->ring_write;
	  if (i > l)
	    i = l;
	  memcpy(c->ring_write, m, i);
	  m += i;
	  l -= i;
	  c->ring_write += i;
	  if (c->ring_write == c->ring_end)
	    c->ring_write = c->ring_buf;
	}
    }
}

/* Set time format override for the current session */
void
cli_set_timeformat(cli *c, const struct timeformat tf)
{
  size_t len1 = strlen(tf.fmt1) + 1;
  size_t len2 = tf.fmt2 ? strlen(tf.fmt2) + 1 : 0;

  if (len1 > TM_DATETIME_BUFFER_SIZE || len2 > TM_DATETIME_BUFFER_SIZE)
  {
    cli_msg(9003, "Format string too long");
    return;
  }

  struct timeformat *old_tf = c->tf;
  struct timeformat *new_tf = mb_allocz(c->pool, sizeof(struct timeformat));
  new_tf->fmt1 = memcpy(mb_alloc(c->pool, len1), tf.fmt1, len1);
  new_tf->fmt2 = tf.fmt2 ? memcpy(mb_alloc(c->pool, len2), tf.fmt2, len2) : NULL;
  new_tf->limit = tf.limit;
  c->tf = new_tf;

  if (old_tf)
  {
    mb_free((void *) old_tf->fmt1);
    mb_free((void *) old_tf->fmt2);
    mb_free(old_tf);
  }

  cli_msg(0, "");
}

/* Hack for scheduled undo notification */
extern cli *cmd_reconfig_stored_cli;

void
cli_free(cli *c)
{
  cli_set_log_echo(c, 0, 0);
  if (c->cleanup)
    c->cleanup(c);
  if (c == cmd_reconfig_stored_cli)
    cmd_reconfig_stored_cli = NULL;
  rfree(c->pool);
}

/**
 * cli_init - initialize the CLI module
 *
 * This function is called during BIRD startup to initialize
 * the internal data structures of the CLI module.
 */
void
cli_init(void)
{
  cli_pool = rp_new(&root_pool, "CLI");
  init_list(&cli_log_hooks);
  cli_log_inited = 1;
}
