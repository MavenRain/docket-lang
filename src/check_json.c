/* The CLI and MCP count the same checked guest declarations. */
#include <stdio.h>
#include <string.h>
#include "agent.h"
#include "json.h"

static void quoted(FILE *out, const char *str) {
  /* A host path can contain invalid bytes. Escape those paths byte by byte. */
  int utf8 = json_utf8_valid(str, strlen(str));
  fputc('"', out);
  for (const unsigned char *s = (const unsigned char *)str; *s; ++s) {
    if (*s == '"' || *s == '\\') fputc('\\', out);
    if (*s < 32 || *s == 127 || (!utf8 && *s >= 128)) fprintf(out, "\\u%04x", (unsigned)*s);
    else fputc(*s, out);
  }
  fputc('"', out);
}

static const char *hint(const Diag *d) {
  const char *code = d->code;
  if (!strncmp(code, "LEX", 3) || !strncmp(code, "PARSE", 5))
    return "Check the syntax at this token and the preceding delimiter.";
  if (!strcmp(code, "NAME_UNKNOWN"))
    return "Check the spelling with query name. Put the definition before its use in this file.";
  if (!strcmp(code, "REFUSE_TRAP")) {
    if (strstr(d->msg, "abort")) return "Remove abort. Use preflight and return Occupied or Full.";
    if (strstr(d->msg, "prefix word")) return "Supply a closed program word with checked reply indices.";
    return "Prove the bound here or handle both cases of the option.";
  }
  if (!strcmp(code, "REFUSE_CELL")) return "Check the generators, fields and faces of the signature.";
  if (!strcmp(code, "REFUSE_REC")) return "Use an earlier definition or a structural fold.";
  if (!strcmp(code, "PATH_END") || !strcmp(code, "TYPE_REFL"))
    return "Check both endpoints. Correct the term or supply a proof of this path.";
  if (!strncmp(code, "IO", 2)) return "Check the input path and file size.";
  if (!strncmp(code, "TYPE", 4))
    return "Check the declared type and each argument. Use query type for a stored name.";
  return "Check the indicated term against its expected type and scope.";
}

int check_json(FILE *out, const char *path, const char *text, size_t len, const Diag *input_error) {
  Arena arena;
  Diag d;
  DeclList decls = {0};
  Machine m = {0};
  size_t parsed = 0, typed = 0, laws = 0;
  int line = 0, col = 0;
  arena_init(&arena, ARENA_LIMIT_BYTES);
  diag_init(&d);
  if (input_error) d = *input_error;
  else if (len > SOURCE_MAX_BYTES)
    diag_fail(&d, "IO_SIZE", NULL, "%s is larger than %zu bytes", path, (size_t)SOURCE_MAX_BYTES);
  else if (!front_load(&arena, path, text, len, &decls, &d) ||
           !check_program(&arena, &decls, &m, &d, CHECK_GUEST)) {
    if (!d.set) diag_fail(&d, "CHECK", NULL, "The source check did not complete.");
  }
  for (size_t i = 0; i < decls.count; ++i) {
    const Decl *decl = &decls.items[i];
    if (decl->origin != ORIGIN_PROGRAM) continue;
    if (decl->kind == DECL_DEF) parsed++;
    /* The checker keeps the actual name pointer for the active declaration.
       A second declaration can have the same spelling in a rejected file. */
    if (d.set && decl->name && decl->name == m.def) {
      line = decl->line;
      col = decl->col;
    }
  }
  for (uint32_t i = 0; i < m.def_count; ++i) {
    const DefInfo *def = &m.defs[i];
    if (def->origin != ORIGIN_PROGRAM || !def->body || !def->type) continue;
    typed++;
    if (def->type->kind == VAL_PATHP) laws++;
  }
  fprintf(out, "{\"ok\":%s,\"file\":", d.set ? "false" : "true");
  quoted(out, path);
  fprintf(out, ",\"counts\":{\"parsed\":%zu,\"typed\":%zu,\"laws_discharged\":%zu},\"diagnostic\":", parsed, typed, laws);
  if (d.set) {
    /* The lexer and parser put the exact token location after the file name. */
    size_t n = strlen(path);
    int row, column;
    if ((!strncmp(d.code, "LEX", 3) || !strncmp(d.code, "PARSE", 5)) &&
        !strncmp(d.msg, path, n) && sscanf(d.msg + n, ":%d:%d:", &row, &column) == 2) {
      line = row;
      col = column;
    }
    fputs("{\"code\":", out);
    quoted(out, d.code);
    fputs(",\"definition\":", out);
    quoted(out, d.def);
    fprintf(out, ",\"line\":%d,\"column\":%d,\"message\":", line, col);
    quoted(out, d.msg);
    fputs(",\"hint\":", out);
    quoted(out, hint(&d));
    fputc('}', out);
  } else fputs("null", out);
  fputs("}\n", out);
  arena_release(&arena);
  return input_error || len > SOURCE_MAX_BYTES || ferror(out) ? 2 : d.set ? 1 : 0;
}
