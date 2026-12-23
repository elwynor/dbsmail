/****************************************************************************
 *                                                                          *
 *   DBSMail - FidoNet mailer / tosser for Worldgroup               v2.10e  *
 *                                                                          *
 *   DBSZOO.C - unpacking ZOO mail bundles                                  *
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
   Methods 0 (stored), 1 (LZW with 13 bit codes) and 2 (the LHA block coder).
   Deleted entries and entries with a folder name are skipped or refused.
   The rules of DBSZIP.C apply (temporary file first, CRC checked, nothing
   overwritten, plain 8.3 .PKT names only).
*/

#include <stdio.h>
#include <string.h>
#include "DBSZIP.H"

#define ZOO_TAG       0xFDC4A7DCUL
#define ZOO_CLEAR     256
#define ZOO_EOF       257
#define ZOO_FIRST     258
#define ZOO_BITS      13
#define ZOO_ENTRY     58                /* fixed part of a type 2 entry    */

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
 * zoolzw - LZW, 9 to 13 bit codes, low bit first.  256 clears the table and
 *          257 ends the data.  A code gets wider as soon as the table
 *          is one entry short of filling the old width.
 */
static VOID
zoolzw(struct dbszip *z)
{
    UINT nfree=ZOO_FIRST, code, incode, old=0, fin=0, sp, maxmax=1U << ZOO_BITS;
    INT nbits=9, first=1, c;
    UCHAR *suffix, *stack;

#ifdef __MSDOS__
    suffix=z->window;                   /* the window is not needed here   */
    stack=z->window+(1U << DBS_ZBITS);
    z->obuf=z->window+2*(1U << DBS_ZBITS);
    z->osize=DBS_ZWINDOW-2*(1U << DBS_ZBITS);
#else
    suffix=z->lzsuffix;
    stack=z->lzstack;
#endif
    z->bitbuf=0;
    z->bitcnt=0;
    for ( ; ; ) {
        while (z->bitcnt < nbits) {
            if ((c=dbsZipByte(z)) < 0) {
                z->err=1;               /* the end mark never came         */
                return;
            }
            z->bitbuf|=(ULONG)c << z->bitcnt;
            z->bitcnt+=8;
        }
        code=(UINT)(z->bitbuf&((1UL << nbits)-1));
        z->bitbuf>>=nbits;
        z->bitcnt-=nbits;
        if (code == ZOO_EOF) {
            return;
        }
        if (code == ZOO_CLEAR) {
            nbits=9;
            nfree=ZOO_FIRST;
            first=1;
            continue;
        }
        if (first) {
            if (code > 255) {
                z->err=1;
                return;
            }
            fin=old=code;
            dbsZipPut(z,(INT)code);
            first=0;
            continue;
        }
        incode=code;
        sp=0;
        if (code >= nfree) {
            if (code > nfree) {
                z->err=1;
                return;
            }
            stack[sp++]=(UCHAR)fin;
            code=old;
        }
        while (code >= ZOO_FIRST) {
            if (sp >= maxmax-2) {
                z->err=1;
                return;
            }
            stack[sp++]=suffix[code];
            code=z->lzprefix[code];
        }
        fin=code;
        stack[sp++]=(UCHAR)code;
        while (sp > 0) {
            dbsZipPut(z,stack[--sp]);
        }
        if (nfree < maxmax) {
            z->lzprefix[nfree]=(USHORT)old;
            suffix[nfree]=(UCHAR)fin;
            nfree++;
            if (nfree >= (1U << nbits) && nbits < ZOO_BITS) {
                nbits++;
            }
        }
        old=incode;
        if (z->err) {
            return;
        }
    }
}

/*
 * dbsZooNext - unpack the next member of a ZOO archive
 */
INT
dbsZooNext(struct dbszip *z,    /* archive state                           */
           const CHAR *dir)     /* folder to unpack into                   */
{
    UCHAR *h=z->arjhdr;
    ULONG next, off, csize, length;
    UINT n, crc, method;
    INT c, skip;
    CHAR name[14];
    LONG here;

    if (z->left == 0) {
        return(0);
    }
    if (strlen(dir) > 130) {
        return(-1);
    }
    for ( ; ; ) {
        here=z->dirpos;
        if (here == 0L) {
            z->left=0;
            return(0);
        }
        if (fseek(z->fp,here,SEEK_SET) != 0) {
            return(-1);
        }
        n=(UINT)fread(h,1,ZOO_ENTRY,z->fp);
        if (n < 51 || get32(h) != ZOO_TAG || (h[4] != 1 && h[4] != 2)) {
            return(-1);
        }
        memset(h+n,0,ZOO_ENTRY-n);      /* the last entry may stop short   */
        next=get32(h+6);
        if (next != 0 && (LONG)next <= here) {
            return(-1);                 /* going nowhere or backwards      */
        }
        z->dirpos=(LONG)next;
        if (next == 0 && get32(h+10) == 0) {
            z->left=0;                  /* the empty entry that ends it    */
            return(0);
        }
        skip=h[30] != 0;                /* deleted                         */
        if (!skip) {
            break;
        }
    }
    method=h[5];
    off=get32(h+10);
    crc=get16(h+18);
    length=get32(h+20);
    csize=get32(h+24);
    memcpy(name,h+38,13);
    name[13]='\0';
    if (method > 2 || csize > DBS_ZMAXOUT || length > DBS_ZMAXOUT
     || (h[4] == 2 && h[57] != 0) || !dbsZipFits(z,name,(INT)strlen(name))) {
        return(-1);
    }
    z->crc16=1;
    z->rle=0;
    if (fseek(z->fp,(LONG)off,SEEK_SET) != 0 || !dbsZipBegin(z,dir)) {
        return(-1);
    }
    z->inleft=(LONG)csize;
    if (method == 0) {
        if (csize != length) {
            z->err=1;
        }
        for (n=0 ; n < csize && !z->err ; n++) {
            if ((c=dbsZipByte(z)) < 0) {
                z->err=1;
                break;
            }
            dbsZipPut(z,c);
        }
    }
    else if (method == 1) {
        zoolzw(z);
    }
    else {
        dbsZipHufLz(z,length,14,4,8192U,1);
    }
    dbsZipEnd(z);
    if (z->err || (ULONG)z->total != length || (UINT)z->crc != crc) {
        remove(z->tmp);
        z->tmp[0]='\0';
        return(-1);
    }
    c=dbsZipDeliver(dir,z->tmp,name);
    z->tmp[0]='\0';
    if (z->dirpos == 0L) {
        z->left=0;
    }
    return(c);
}
