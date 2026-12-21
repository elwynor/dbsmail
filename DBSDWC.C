/****************************************************************************
 *                                                                          *
 *   DBSMail - FidoNet mailer / tosser for Worldgroup               v2.10d  *
 *                                                                          *
 *   DBSDWC.C - unpacking DWC mail bundles                                  *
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
   DWC archives keep the directory at the end: the packed files one after
   the other, then a 34 byte entry for each (name, size, date, packed size,
   where the data starts, method, CRC-16 of the packed bytes), then a 27 byte
   closing record (its length, the entry length, the name of the header file,
   date, number of entries and "DWC").

   Method 2 is stored, method 1 is Lempel-Ziv-Welch: the codes are written
   high bit first, 9 bits wide to start with.  There is no clear code and no
   end code.  Every 512 table entries (when the next free code is a multiple
   of 512) a 3 bit field comes first and the width for the next 512 codes is
   what it takes to count them; 0 means go on, 1 means the table was full
   and starts again.  The table holds up to 22528 entries (the size
   setting) or 12288 (the speed setting); the 16-bit build takes 22528.

   Passworded files (method bit $40), other methods and anything the
   directory does not agree with are refused.  The rules of DBSZIP.C apply
   (temporary file first, CRC checked, nothing overwritten, plain 8.3 .PKT
   names only).
*/

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "DBSZIP.H"

#ifdef __MSDOS__
#define DW_MAXN       22528U
#else
#define DW_MAXN       32768U
#endif
#define DW_ENTRY      34
#define DW_TAIL       27

struct dwc {
    USHORT *prefix;
    UCHAR *suffix;
    UCHAR *stack;
    ULONG bb;                           /* bit reader                      */
    INT bn;
    INT bad;
    UINT crc;                           /* CRC-16 of the packed bytes      */
    struct dbszip *z;
};

#ifdef __MSDOS__
static USHORT *dwprefix;                /* taken once, never given back    */
static UCHAR *dwsuffix, *dwstack;
#endif

static ULONG
get32(const UCHAR *p)
{
    return((ULONG)p[0] | ((ULONG)p[1] << 8) | ((ULONG)p[2] << 16)
          | ((ULONG)p[3] << 24));
}

/*
 * dbsDwcCheck - 1 if the file ends in a DWC closing record
 */
INT
dbsDwcCheck(FILE *fp)
{
    UCHAR t[DW_TAIL];
    LONG size;
    ULONG cnt;

    if (fseek(fp,0L,SEEK_END) != 0 || (size=ftell(fp)) < (LONG)DW_TAIL
     || fseek(fp,size-(LONG)DW_TAIL,SEEK_SET) != 0
     || fread(t,1,DW_TAIL,fp) != DW_TAIL) {
        return(0);
    }
    cnt=get32(t+20);
    return(t[0] == 0x1B && t[1] == 0 && t[2] == DW_ENTRY
        && t[24] == 'D' && t[25] == 'W' && t[26] == 'C'
        && cnt > 0UL && cnt <= 4000UL
        && (ULONG)size >= DW_TAIL+(ULONG)DW_ENTRY*cnt);
}

static INT
rbyte(struct dwc *d)
{
    INT c;
    UCHAR b;

    if ((c=dbsZipByte(d->z)) < 0) {
        d->bad=1;
        return(0);
    }
    b=(UCHAR)c;
    d->crc=dbsZipCrc16(d->crc,&b,1);
    return(c);
}

/*
 * bits - the next n bits (n <= 16), the high bit first
 */
static UINT
bits(struct dwc *d, INT n)
{
    UINT v;

    while (d->bn < n) {
        d->bb=((d->bb << 8)|(ULONG)rbyte(d))&0xFFFFFFUL;
        d->bn+=8;
    }
    v=(UINT)((d->bb >> (d->bn-n)) & ((1UL << n)-1UL));
    d->bn-=n;
    return(v);
}

/*
 * unpack - decode 'osize' bytes of LZW into the output
 */
static INT
unpack(struct dwc *d, ULONG osize)
{
    ULONG made=0;
    UINT c, nxt=256, i=0, en, v, k, sp;
    INT w=9, prev=-1, first=0;

    while (made < osize) {
        en=256U+i;
        if (i > 0 && (en&511U) == 0) {
            v=bits(d,3);
            if (v == 1) {               /* the table was full              */
                nxt=256;
                w=9;
                i=0;
                prev=-1;
                continue;
            }
            if (v != 0 || en >= DW_MAXN) {
                return(0);
            }
            w=0;
            for (k=en+511U ; k != 0 ; k>>=1) {
                w++;
            }
        }
        c=bits(d,w);
        if (d->bad || d->z->err) {
            return(0);
        }
        i++;
        if (prev < 0) {
            if (c >= 256U) {
                return(0);
            }
            dbsZipPut(d->z,(INT)c);
            made++;
            prev=(INT)c;
            first=(INT)c;
            continue;
        }
        sp=0;
        if (c < nxt) {
            k=c;
        }
        else if (c == nxt) {
            d->stack[sp++]=(UCHAR)first;
            k=(UINT)prev;
        }
        else {
            return(0);
        }
        while (k >= 256U) {
            d->stack[sp++]=d->suffix[k];
            k=d->prefix[k];
            if (sp >= DW_MAXN) {
                return(0);
            }
        }
        d->stack[sp++]=(UCHAR)k;
        if ((ULONG)sp > osize-made || nxt >= DW_MAXN) {
            return(0);
        }
        d->prefix[nxt]=(USHORT)prev;
        d->suffix[nxt]=(UCHAR)k;
        nxt++;
        made+=sp;
        first=(INT)k;
        while (sp > 0) {
            dbsZipPut(d->z,d->stack[--sp]);
        }
        prev=(INT)c;
    }
    return(1);
}

/*
 * dbsDwcNext - unpack the next member of a DWC archive
 */
INT
dbsDwcNext(struct dbszip *z,    /* archive state                           */
           const CHAR *dir)     /* folder to unpack into                   */
{
    UCHAR t[DW_TAIL], e[DW_ENTRY];
    CHAR name[14];
    ULONG osize, csize, offset, cnt, dp;
    LONG size;
    UINT crc, nlen;
    INT c, ok=1;
    struct dwc d;

    if (z->left == 0) {
        return(0);
    }
    if (strlen(dir) > 130 || fseek(z->fp,0L,SEEK_END) != 0
     || (size=ftell(z->fp)) < (LONG)DW_TAIL
     || fseek(z->fp,size-(LONG)DW_TAIL,SEEK_SET) != 0
     || fread(t,1,DW_TAIL,z->fp) != DW_TAIL) {
        return(-1);
    }
    cnt=get32(t+20);
    if (cnt == 0UL || cnt > 4000UL
     || (ULONG)size < DW_TAIL+(ULONG)DW_ENTRY*cnt) {
        return(-1);
    }
    if ((ULONG)z->dirpos >= cnt) {      /* that was the last one           */
        z->left=0;
        return(0);
    }
    dp=(ULONG)size-DW_TAIL-(ULONG)DW_ENTRY*cnt;
    if (fseek(z->fp,(LONG)(dp+(ULONG)DW_ENTRY*(ULONG)z->dirpos),SEEK_SET) != 0
     || fread(e,1,DW_ENTRY,z->fp) != DW_ENTRY) {
        return(-1);
    }
    z->dirpos++;
    for (nlen=0 ; nlen < 13 && e[nlen] != '\0' ; nlen++) {
        name[nlen]=(CHAR)e[nlen];
    }
    name[nlen]='\0';
    osize=get32(e+13);
    csize=get32(e+21);
    offset=get32(e+25);
    crc=(UINT)e[32]|((UINT)e[33] << 8);
    if (nlen == 0 || nlen == 13 || (e[29] != 1 && e[29] != 2)
     || e[30] != 0 || e[31] != 0 || osize > DBS_ZMAXOUT
     || csize > DBS_ZMAXOUT || (e[29] == 2 && csize != osize)
     || offset > dp || csize > dp-offset || !dbsZipFits(z,name,(INT)nlen)) {
        return(-1);                     /* passworded, or not ours         */
    }
    z->crc16=0;
    z->rle=0;
    if (fseek(z->fp,(LONG)offset,SEEK_SET) != 0 || !dbsZipBegin(z,dir)) {
        return(-1);
    }
    z->inleft=(LONG)csize;
    d.z=z;
    d.bb=0;
    d.bn=0;
    d.bad=0;
    d.crc=0;
    if (e[29] == 2) {
        for ( ; csize > 0 ; csize--) {
            c=rbyte(&d);
            if (d.bad) {
                ok=0;
                break;
            }
            dbsZipPut(z,c);
        }
    }
    else {
#ifdef __MSDOS__
        if (dwprefix == NULL) {
            dwprefix=(USHORT *)alczer(DW_MAXN*sizeof(USHORT));
            dwsuffix=(UCHAR *)alczer(DW_MAXN);
            dwstack=(UCHAR *)alczer(DW_MAXN);
        }
        d.prefix=dwprefix;
        d.suffix=dwsuffix;
        d.stack=dwstack;
#else
        d.prefix=(USHORT *)malloc(DW_MAXN*sizeof(USHORT));
        d.suffix=(UCHAR *)malloc(DW_MAXN);
        d.stack=(UCHAR *)malloc(DW_MAXN);
#endif
        if (d.prefix == NULL || d.suffix == NULL || d.stack == NULL) {
            ok=0;
        }
        else {
            ok=unpack(&d,osize);
            while (ok && z->inleft > 0) {   /* the CRC covers all of it    */
                rbyte(&d);
                ok=!d.bad;
            }
        }
#ifndef __MSDOS__
        free(d.prefix);
        free(d.suffix);
        free(d.stack);
#endif
    }
    dbsZipEnd(z);
    if (!ok || z->err || (ULONG)z->total != osize || d.crc != crc) {
        remove(z->tmp);
        z->tmp[0]='\0';
        return(-1);
    }
    c=dbsZipDeliver(dir,z->tmp,name);
    z->tmp[0]='\0';
    return(c);
}
