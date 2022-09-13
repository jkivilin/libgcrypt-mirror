/* t-invalid-arg.c -  Tests for invalid arguments handling
 *
 * Copyright (C) 2022 Jussi Kivilinna <jussi.kivilinna@iki.fi>
 *
 * This file is part of Libgcrypt.
 *
 * Libgcrypt is free software; you can redistribute it and/or modify
 * it under the terms of the GNU Lesser General Public License as
 * published by the Free Software Foundation; either version 2.1 of
 * the License, or (at your option) any later version.
 *
 * Libgcrypt is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this program; if not, write to the Free Software
 * Foundation, Inc., 59 Temple Place - Suite 330, Boston, MA 02111-1307, USA
 */

#ifdef HAVE_CONFIG_H
#include <config.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <assert.h>

#define PGM "t-invalid-arg"
#include "t-common.h"

static int in_fips_mode;


#define EXPECT_TRUE(expr, str) do { \
    if (!(expr)) \
      { \
	(void)fail str; \
	goto out; \
      } \
  } while (0)


#define EXPECT_ERROR(expected, err, str) do { \
    if (gpg_error(expected) != (err)) \
      { \
	(void)fail str; \
	goto out; \
      } \
  } while (0)


static void
log_handler (void *priv, int level, const char *fmt, va_list ap)
{
  (void)priv;
  (void)level;
  (void)fmt;
  (void)ap;
}


static void
check_generic(void)
{
  gcry_error_t err;
  const char *pc;

  /*-------------------------------------------------------------------------*/
  /* gcry_check_version: NULL input pointer.
   *  Expect: returns pointer to library's version number string. */
  pc = gcry_check_version (NULL);
  EXPECT_TRUE(pc != NULL,
	      ("gcry_check_version(NULL) returned NULL pointer!\n"));
  EXPECT_TRUE((pc[0] == '1' && pc[1] == '.'),
	      ("gcry_check_version(NULL) returned string that is "
	       "not version number!\n"));

  /* gcry_check_version: empty input string.
   *  Expect: input not a version number, returns NULL */
  pc = gcry_check_version ("");
  EXPECT_TRUE(pc == NULL,
	      ("gcry_check_version(NULL) returned NULL pointer!\n"));

  /*-------------------------------------------------------------------------*/
  /* gcry_control: unsupported command.
   *  Expect: returns GPG_ERR_INV_OP. */
  err = gcry_control (-1);
  EXPECT_ERROR(GPG_ERR_INV_OP, err,
	       ("gcry_control(-1) returned %x!\n", err));

out:
}



static void
check_md(void)
{
  gcry_md_hd_t hd = NULL;
  gcry_md_hd_t hd2 = NULL;
  gcry_error_t err;

  /*-------------------------------------------------------------------------*/
  /* gcry_md_open: hd pointer NULL.
   *  Expect: returns GPG_ERR_INV_ARG. */
  err = gcry_md_open (NULL, GCRY_MD_SHA256, 0);
  EXPECT_ERROR(GPG_ERR_INV_ARG, err,
	       ("gcry_md_open(hd ptr == NULL) returned %x!\n", err));

  /* gcry_md_open: unsupported algo
   *  Expect: returns GPG_ERR_INV_ARG. */
  err = gcry_md_open (&hd, -1, 0);
  EXPECT_ERROR(GPG_ERR_DIGEST_ALGO, err,
	       ("gcry_md_open(algo == -1) returned %x!\n", err));

  /* gcry_md_open: unsupported flags
   *  Expect: returns GPG_ERR_INV_ARG. */
  err = gcry_md_open (&hd, GCRY_MD_SHA256, -1);
  EXPECT_ERROR(GPG_ERR_INV_ARG, err,
	       ("gcry_md_open(flags == -1) returned %x!\n", err));

  /* Prepare MD context for follow up tests. */
  err = gcry_md_open (&hd, GCRY_MD_SHA256, 0);
  EXPECT_TRUE(err == 0,
	      ("gcry_md_open(SHA256) returned %x!\n", err));
  EXPECT_TRUE(hd != NULL,
	      ("gcry_md_open(SHA256) returned NULL hd!\n"));

  /*-------------------------------------------------------------------------*/
  /* gcry_md_close: hd pointer NULL.
   *  Expect: returns. */
  gcry_md_close (NULL);

  /*-------------------------------------------------------------------------*/
  /* gcry_md_enable: hd pointer NULL.
   *  Expect: returns GPG_ERR_INV_ARG. */
  err = gcry_md_enable (NULL, GCRY_MD_SHA256);
  EXPECT_ERROR(GPG_ERR_INV_ARG, err,
	       ("gcry_md_enable(hd == NULL) returned %x!\n", err));

  /* gcry_md_enable: unsupported algo
   *  Expect: returns GPG_ERR_INV_ARG. */
  err = gcry_md_enable (hd, -1);
  EXPECT_ERROR(GPG_ERR_DIGEST_ALGO, err,
	       ("gcry_md_enable(algo == -1) returned %x!\n", err));

  /* gcry_md_enable: already enabled algo
   *  Expect: success. */
  err = gcry_md_enable (hd, GCRY_MD_SHA256);
  EXPECT_TRUE(err == 0,
	      ("gcry_md_enable(SHA256) returned %x!\n", err));

  /*-------------------------------------------------------------------------*/
  /* gcry_md_copy: destination pointer NULL.
   *  Expect: returns GPG_ERR_INV_ARG. */
  err = gcry_md_copy (NULL, hd);
  EXPECT_ERROR(GPG_ERR_INV_ARG, err,
	       ("gcry_md_copy(NULL, hd) returned %x!\n", err));

  /* gcry_md_copy: source pointer NULL.
   *  Expect: returns GPG_ERR_INV_ARG. */
  err = gcry_md_copy (&hd2, NULL);
  EXPECT_ERROR(GPG_ERR_INV_ARG, err,
	       ("gcry_md_copy(&hd2, NULL) returned %x!\n", err));

out:
  gcry_md_close (hd);
  gcry_md_close (hd2);
}


int
main (int argc, char **argv)
{
  int last_argc = -1;

  if (argc)
    { argc--; argv++; }

  while (argc && last_argc != argc )
    {
      last_argc = argc;
      if (!strcmp (*argv, "--"))
        {
          argc--; argv++;
          break;
        }
      else if (!strcmp (*argv, "--help"))
        {
          fputs ("usage: t-invalid-arg [options]"
                 "Options:\n"
                 " --verbose    print timinigs etc.\n"
                 " --debug      flyswatter\n",
                 stdout);
          exit (0);
        }
      else if (!strcmp (*argv, "--verbose"))
        {
          verbose++;
          argc--; argv++;
        }
      else if (!strcmp (*argv, "--debug"))
        {
          verbose += 2;
          debug++;
          argc--; argv++;
        }
      else if (!strncmp (*argv, "--", 2))
        die ("unknown option '%s'\n", *argv);
    }

  if (!gcry_check_version (GCRYPT_VERSION))
    die ("version mismatch\n");

  if (gcry_fips_mode_active ())
    in_fips_mode = 1;

  if (!in_fips_mode)
    xgcry_control ((GCRYCTL_DISABLE_SECMEM, 0));

  xgcry_control ((GCRYCTL_INITIALIZATION_FINISHED, 0));
  if (debug)
    xgcry_control ((GCRYCTL_SET_DEBUG_FLAGS, 1u, 0));

  gcry_set_log_handler (log_handler, NULL);

  {
      check_generic ();
      check_md ();
  }

  return error_count ? 1 : 0;
}
