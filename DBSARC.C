/****************************************************************************
 *                                                                          *
 *   DBSMail - FidoNet mailer / tosser for Worldgroup               v2.10d  *
 *                                                                          *
 *   DBSARC.C - unpacking ARC and PKARC mail bundles                        *
 *                                                                          *
 *   Original development: Matt McIntosh, DachshBoard Software              *
 *   Converted by Elwynor Technologies                                      *
 *                                                                          *
 * Copyright (C) 2026 Elwynor Technologies.  All Rights Reserved.           *
 *                                                                          *
 * This program is free software: you can redistribute it and/or modify     *
 * it under the terms of the GNU Affero General Public License as published *
 * by the Free Software Foundation, either version 3 of the License, or     *
 * (at your option) any later version.                                      *
 *                                                                          *
 * This program is distributed in the hope that it will be useful,          *
 * but WITHOUT ANY WARRANTY; without even the implied warranty of           *
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the             *
 * GNU Affero General Public License for more details.                      *
 *                                                                          *
 * You should have received a copy of the GNU Affero General Public License *
 * along with this program. If not, see <https://www.gnu.org/licenses/>.    *
 *                                                                          *
 ****************************************************************************/

/*
   Members with a plain 8.3 name ending .PKT are accepted; the rules of
   DBSZIP.C apply (temporary file first, CRC checked, nothing overwritten).

   Methods: 1 and 2 stored, 3 packed, 4 squeezed, 8 crunched (ARC) and
   9 squashed (PKARC), 10 crushed and 11 distilled (PAK, in DBSPAK.C).  The old
   static crunch methods 5, 6 and 7 are not read.
*/

#include <stdio.h>
#include <string.h>
#include "DBSZIP.H"

#define ARC_PACKED    3
#define ARC_SQUEEZED  4
#define ARC_CRUNCHED  8
#define ARC_SQUASHED  9
#define ARC_CRUSHED   10
#define ARC_DISTILLED 11

static UINT
get16(const UCHAR *p)
{
    return(p[0] | ((UINT)p[1] << 8));
}

static ULONG
get32(const UCHAR *p)
{
    return(get16(p) | ((ULONG)get16(p+2) << 16));
}

/*
 * unsqueeze - Huffman coded data: a tree, then the bits, low bit first
 */
static VOID
unsqueeze(struct dbszip *z)
{
    INT nodes, i, k, node, steps, c, sym, bit;
    UINT v;

    if ((c=dbsZipByte(z)) < 0) {
        z->err=1;
        return;
    }
    nodes=c;
    if ((c=dbsZipByte(z)) < 0) {
        z->err=1;
        return;
    }
    nodes|=c << 8;
    if (nodes > 256) {
        z->err=1;
        return;
    }
    for (i=0 ; i < nodes ; i++) {
        for (k=0 ; k < 2 ; k++) {
            if ((c=dbsZipByte(z)) < 0) {
                z->err=1;
                return;
            }
            v=(UINT)c;
            if ((c=dbsZipByte(z)) < 0) {
                z->err=1;
                return;
            }
            v|=(UINT)c << 8;
            z->sqnode[i][k]=(SHORT)v;
            if ((SHORT)v >= nodes || (SHORT)v < -257) {
                z->err=1;               /* beyond the tree, or the symbols */
                return;
            }
        }
    }
    if (nodes == 0) {
        return;                         /* nothing but the end mark        */
    }
    z->bitbuf=0;
    z->bitcnt=0;
    node=0;
    steps=0;
    for ( ; ; ) {
        if (z->bitcnt == 0) {
            if ((c=dbsZipByte(z)) < 0) {
                z->err=1;
                return;
            }
            z->bitbuf=(ULONG)c;
            z->bitcnt=8;
        }
        bit=(INT)(z->bitbuf&1);
        z->bitbuf>>=1;
        z->bitcnt--;
        i=z->sqnode[node][bit];
        if (i >= 0) {
            node=i;
            if (++steps > nodes) {
                z->err=1;               /* a loop in the tree              */
                return;
            }
            continue;
        }
        sym=-(i+1);
        if (sym == 256) {
            return;
        }
        dbsZipPut(z,sym);
        if (z->err) {
            return;
        }
        node=0;
        steps=0;
    }
}

/*
 * dbsArcNext - unpack the next member of an ARC archive
 */
INT
dbsArcNext(struct dbszip *z,    /* archive state                           */
           const CHAR *dir)     /* folder to unpack into                   */
{
    UCHAR h[27];
    CHAR name[14];
    ULONG csize, length;
    UINT crc;
    INT method, c, nlen, hlen;
    LONG n;

    if (z->left == 0) {
        return(0);
    }
    if (strlen(dir) > 130 || fseek(z->fp,z->dirpos,SEEK_SET) != 0) {
        return(-1);
    }
    if ((c=fgetc(z->fp)) == EOF) {
        z->left=0;                      /* no end mark: accept the end     */
        return(0);
    }
    if (c != 0x1A || (method=fgetc(z->fp)) == EOF) {
        return(-1);
    }
    if (method == 0) {
        z->left=0;
        return(0);
    }
    hlen=method == 1 ? 23 : 27;
    if (fread(h,1,hlen,z->fp) != (UINT)hlen) {
        return(-1);
    }
    memcpy(name,h,13);
    name[13]='\0';
    csize=get32(h+13);
    crc=get16(h+21);
    length=method == 1 ? csize : get32(h+23);
    z->dirpos+=2L+hlen+(LONG)csize;     /* the header after this member    */
    nlen=(INT)strlen(name);
    if (csize > DBS_ZMAXOUT || length > DBS_ZMAXOUT || method > ARC_DISTILLED
     || (method >= 5 && method <= 7) || !dbsZipFits(z,name,nlen)) {
        return(-1);
    }
    z->crc16=1;
    if (!dbsZipBegin(z,dir)) {
        return(-1);
    }
    z->inleft=(LONG)csize;
    z->rle=method == ARC_PACKED || method == ARC_SQUEEZED
        || method == ARC_CRUNCHED;
    if (method == ARC_SQUEEZED) {
        unsqueeze(z);
    }
    else if (method == ARC_CRUSHED) {
        dbsPakCrush(z);
    }
    else if (method == ARC_DISTILLED) {
        dbsPakDistill(z);
    }
    else if (method == ARC_CRUNCHED || method == ARC_SQUASHED) {
        if (method == ARC_CRUNCHED) {
            c=dbsZipByte(z);            /* the widest code in use          */
        }
        else {
            c=13;
        }
        if (c < 9 || c > DBS_ZBITS) {
            z->err=1;
        }
        else {
            dbsZipLzw(z,c,1);
        }
    }
    else {
        for (n=(LONG)csize ; n > 0 && !z->err ; n--) {
            if ((c=dbsZipByte(z)) < 0) {
                z->err=1;
                break;
            }
            dbsZipPut(z,c);
        }
    }
    dbsZipEnd(z);
    if (z->err || (ULONG)z->total != length || (UINT)z->crc != crc) {
        remove(z->tmp);
        z->tmp[0]='\0';
        return(-1);
    }
    c=dbsZipDeliver(dir,z->tmp,name);
    z->tmp[0]='\0';
    return(c);
}
