/* Rijndael (AES) for GnuPG - PowerPC Vector Crypto AES implementation
 * Copyright 2021- IBM Inc. All rights reserved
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
 * License along with this program; if not, see <http://www.gnu.org/licenses/>.
 *
 * Alternatively, this code may be used in OpenSSL from The OpenSSL Project,
 * and Cryptogams by Andy Polyakov, and if made part of a release of either
 * or both projects, is thereafter dual-licensed under the license said project
 * is released under.
 */

#include <config.h>

#include "rijndael-internal.h"
#include "cipher-internal.h"
#include "bufhelp.h"

#ifdef USE_PPC_CRYPTO_WITH_PPC9LE


extern size_t gcry_ppc_aes_gcm_encrypt (const void *inp, void *out, size_t len,
               const unsigned char *key, unsigned char iv[16],
               void *Xip);
extern size_t gcry_ppc_aes_gcm_decrypt (const void *inp, void *out, size_t len,
               const unsigned char *key, unsigned char iv[16],
               void *Xip);

size_t _gcry_aes_p10le_gcm_crypt(gcry_cipher_hd_t c, void *outbuf_arg,
                      const void *inbuf_arg, size_t nblocks, int encrypt)
{
    RIJNDAEL_context *ctx = (RIJNDAEL_context *) &c->context.c;
    unsigned char *rk = (unsigned char *) ctx->u1.keyschedule;
    unsigned char *gcm_table = (unsigned char *) c->u_mode.gcm.gcm_table;
    unsigned char *iv = c->u_ctr.ctr;
    unsigned char *Xi = c->u_mode.gcm.u_tag.tag;
    int	s;
    size_t len = nblocks * GCRY_GCM_BLOCK_LEN;

    /*
     * This is what the aes-gcm asembly code expects some input parameters.
     *
     *   - Number of rounds is at 480 offset from rk (rk->rounds)
     *   - Xi at 256 offset from gcm_table
     */
    bcopy (Xi, gcm_table+256, 16);

    if (encrypt) {
        s = gcry_ppc_aes_gcm_encrypt((const void *) inbuf_arg, (void *) outbuf_arg, len, (const unsigned char *) rk, iv, (void *) gcm_table);
    } else {
        s = gcry_ppc_aes_gcm_decrypt((const void *) inbuf_arg, (void *) outbuf_arg, len, (const unsigned char *) rk, iv, (void *) gcm_table);
    }
    bcopy (gcm_table+256, Xi, 16);

    /*
     * Return number of blocks done.
     */
    s = s / GCRY_GCM_BLOCK_LEN;
    s = nblocks - s;
    return ( s );
}


#endif /* USE_PPC_CRYPTO_WITH_PPC9LE */
