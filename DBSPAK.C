/****************************************************************************
 *                                                                          *
 *   DBSMail - FidoNet mailer / tosser for Worldgroup               v2.10d  *
 *                                                                          *
 *   DBSPAK.C - the two PAK compression methods: crushed and distilled      *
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
   Crushed (ARC method 10): a Lempel-Ziv-Welch coder whose table holds up to
   7935 strings; when it is full the least recently used one is replaced.
   Codes are read low bit first.  The code width starts at 1 bit and grows
   with the table.  Mostly literal data is coded as a flag bit followed by
   either an 8 bit byte or a code; once most of the recent codes refer to
   table strings the flags are dropped.  The result goes through the usual
   0x90 repeat filter of ARC.

   Distilled (ARC method 11): one Huffman tree for literals, the end mark and
   match lengths, kept at the head of the data as an array of node indexes,
   then matches against an 8K window that starts out filled with spaces.
   Distances are a fixed 64 symbol prefix code plus up to seven further bits,
   the number growing with the amount of data already written.

   Both fit the 16-bit build: the tables live in the shared window buffer.
*/

#include <stdio.h>
#include <string.h>
#include "DBSZIP.H"

#define CR_MAXSLOT    0x1EFF            /* last table entry in use         */
#define CR_WINDOW     500               /* codes watched to pick the mode  */
#define CR_MODELEVEL  0x177             /* table references needed         */
#define DI_RING       0x2000U           /* distilled history               */
#define DI_MAXNODES   0x275             /* biggest tree description        */

/* first 8 bits of a distance prefix code (low bit first) -> symbol 0..63    */
static const UCHAR distab[256]={
    0,4,1,24,2,12,5,25,0,13,6,26,3,14,7,48,0,8,1,27,2,15,9,28,0,16,10,29,3,17,11,49,
    0,4,1,30,2,18,5,31,0,19,6,32,3,20,7,50,0,8,1,33,2,21,9,34,0,22,10,35,3,23,11,51,
    0,4,1,36,2,12,5,37,0,13,6,38,3,14,7,52,0,8,1,39,2,15,9,40,0,16,10,41,3,17,11,53,
    0,4,1,42,2,18,5,43,0,19,6,44,3,20,7,54,0,8,1,45,2,21,9,46,0,22,10,47,3,23,11,55,
    0,4,1,24,2,12,5,25,0,13,6,26,3,14,7,56,0,8,1,27,2,15,9,28,0,16,10,29,3,17,11,57,
    0,4,1,30,2,18,5,31,0,19,6,32,3,20,7,58,0,8,1,33,2,21,9,34,0,22,10,35,3,23,11,59,
    0,4,1,36,2,12,5,37,0,13,6,38,3,14,7,60,0,8,1,39,2,15,9,40,0,16,10,41,3,17,11,61,
    0,4,1,42,2,18,5,43,0,19,6,44,3,20,7,62,0,8,1,45,2,21,9,46,0,22,10,47,3,23,11,63
};

/*
 * pbits - the next n bits (n <= 16), low bit first; sets err at the end of
 *         the input
 */
static UINT
pbits(struct dbszip *z,         /* decoder state                           */
      INT n)                    /* how many bits                           */
{
    UINT v;
    INT c;

    while (z->bitcnt < n) {
        if ((c=dbsZipByte(z)) < 0) {
            z->err=1;
            return(0);
        }
        z->bitbuf|=(ULONG)c << z->bitcnt;
        z->bitcnt+=8;
    }
    v=(UINT)(z->bitbuf&((1UL << n)-1));
    z->bitbuf>>=n;
    z->bitcnt-=n;
    return(v);
}

/*
 * crushput - one byte of the crushed data after the 0x90 repeat filter.  A
 *            0x90 byte followed by 0 is a real 0x90; followed by n it repeats
 *            the byte before so that there are n of them.
 */
static VOID
crushput(struct dbszip *z,      /* decoder state                           */
         INT c,                 /* next byte                               */
         INT *rle,              /* 1: the last byte was 0x90               */
         INT *last)             /* the last byte that was not a marker     */
{
    INT n;

    if (*rle) {
        *rle=0;
        if (c == 0) {
            dbsZipPut(z,0x90);
        }
        else {
            for (n=c-1 ; n > 0 && !z->err ; n--) {
                dbsZipPut(z,*last);
            }
        }
    }
    else if (c == 0x90) {
        *rle=1;
    }
    else {
        *last=c;
        dbsZipPut(z,c);
    }
}

/*
 * dbsPakCrush - unpack one crushed member
 */
VOID
dbsPakCrush(struct dbszip *z)   /* decoder state; input limited by inleft  */
{
    SHORT *prefix=(SHORT *)z->lzprefix;     /* parent, or ~byte at the root*/
    UCHAR *suffix=z->window;                /* last byte of each string    */
    UCHAR *usage=z->window+0x2000;          /* how recently each was used  */
    UCHAR *stack=z->window+0x4000;
    UCHAR *recent=z->window+0x6000;         /* 1: that code was a reference*/
    UINT nextfree=0, limit=2, scan=1, slot, pos=0, v;
    INT nbits=1, mode=1, flag, need, code, old=0, first, depth, count=0;
    INT rle=0, last=0, sp;
    UINT start;
    INT mn;

    z->obuf=z->window+0x6000+CR_WINDOW+12;
    z->osize=DBS_ZWINDOW-(0x6000+CR_WINDOW+12);
    z->bitbuf=0;
    z->bitcnt=0;
    memset(z->window,0,0x6000+CR_WINDOW);
    for ( ; ; ) {
        need=nbits;
        flag=1;
        if (mode) {
            flag=(INT)pbits(z,1);
            if (!flag) {
                need=8;
            }
        }
        v=pbits(z,need);
        if (z->err) {
            return;
        }
        if (mode) {
            code=flag ? (INT)v : ~(INT)v;
        }
        else {
            code=(INT)v-0x100;
        }
        if (code == 0) {
            return;                     /* the end mark                    */
        }
        if (code > 0 && (UINT)code > nextfree) {
            z->err=1;                   /* a string that does not exist    */
            return;
        }
        sp=code;
        depth=0;
        while (sp > 0) {
            usage[sp]=4;
            if (depth >= 0x2000) {
                z->err=1;
                return;
            }
            stack[depth++]=suffix[sp];
            sp=prefix[sp];
        }
        first=~sp&0xFF;                 /* the byte the string starts with */
        stack[depth++]=(UCHAR)first;
        while (depth > 0) {
            crushput(z,stack[--depth],&rle,&last);
        }
        if (z->err) {
            return;
        }
        if (old != 0) {
            if (recent[pos]) {
                count--;
            }
            recent[pos]=(UCHAR)(code > 0);
            if (code > 0) {
                count++;
            }
            if (++pos >= CR_WINDOW) {
                pos=0;
            }
            if ((count < CR_MODELEVEL) != (mode != 0)) {
                mode=!mode;
                limit=1U << nbits;
                if (!mode) {
                    limit-=0x100;
                }
            }
            if (nextfree == CR_MAXSLOT) {   /* full: age the table, reuse  */
                slot=0;                     /* the first string that ran   */
                mn=0x101;                   /* out, else the lowest        */
                start=scan;
                for ( ; ; ) {
                    if (++scan > CR_MAXSLOT) {
                        scan=1;
                    }
                    if ((INT)usage[scan] < mn) {
                        slot=scan;
                        mn=usage[scan];
                    }
                    usage[scan]--;
                    if (usage[scan] == 0 || scan == start) {
                        break;
                    }
                }
            }
            else {
                slot=++nextfree;
                if (nextfree >= limit) {
                    nbits++;
                    limit=1U << nbits;
                    if (!mode) {
                        limit-=0x100;
                    }
                }
            }
            prefix[slot]=(SHORT)old;
            suffix[slot]=(UCHAR)first;
            usage[slot]=2;
        }
        old=code;
    }
}

/*
 * dbsPakDistill - unpack one distilled member
 */
VOID
dbsPakDistill(struct dbszip *z) /* decoder state; input limited by inleft  */
{
    USHORT *tree=z->lzprefix;           /* node pairs; 0x8000+symbol: leaf */
    UCHAR *ring=z->window;              /* the last 8K written             */
    UINT n, width, i, node, v, sym, len, dist, k, bucket, extra, wp=0, hist, a;
    INT steps, dh, bits, b;

    z->obuf=z->window+DI_RING;
    z->osize=DBS_ZWINDOW-DI_RING;
    z->bitbuf=0;
    z->bitcnt=0;
    n=pbits(z,8);
    n|=pbits(z,8) << 8;
    width=pbits(z,8);
    if (z->err || n < 2 || n > DI_MAXNODES || width < 2 || width > 16) {
        z->err=1;
        return;
    }
    for (i=0 ; i < n ; i++) {
        v=pbits(z,(INT)width);
        tree[i]=(USHORT)(v >= n ? 0x8000U | (v-n) : v);
    }
    if (z->err) {
        return;
    }
    memset(ring,' ',DI_RING);
    hist=60;                            /* the spaces count as history     */
    for ( ; ; ) {
        node=n-2;
        for (steps=0 ; ; steps++) {
            v=tree[node+pbits(z,1)];
            if (z->err) {
                return;
            }
            if (v&0x8000U) {
                break;
            }
            if (v > n-2 || steps > (INT)n) {
                z->err=1;
                return;
            }
            node=v;
        }
        sym=v&0x7FFFU;
        if (sym < 256) {
            dbsZipPut(z,(INT)sym);
            ring[wp++&(DI_RING-1)]=(UCHAR)sym;
            hist++;
        }
        else if (sym == 256) {
            return;
        }
        else {
            len=sym-254;
            if (len > 255) {
                z->err=1;
                return;
            }
            bucket=0;                   /* the prefix code, 3 to 8 bits    */
            k=0;
            for (bits=1 ; bits <= 8 ; bits++) {
                k|=pbits(z,1) << (bits-1);
                bucket=distab[k];
                b=bucket < 1 ? 3 : bucket < 4 ? 4 : bucket < 12 ? 5
                    : bucket < 24 ? 6 : bucket < 48 ? 7 : 8;
                if (b <= bits) {
                    break;
                }
            }
            if (z->err) {
                return;
            }
            dh=7;
            if (hist < DI_RING) {
                a=hist >> 5;
                dh=0;
                while (a > 1) {
                    a>>=1;
                    dh++;
                }
            }
            extra=dh > 0 ? pbits(z,dh) : 0;
            dist=((bucket << dh) | extra)+1;
            for (i=0 ; i < len && !z->err ; i++) {
                sym=ring[(wp-dist)&(DI_RING-1)];
                dbsZipPut(z,(INT)sym);
                ring[wp++&(DI_RING-1)]=(UCHAR)sym;
            }
            hist+=len;
        }
        if (z->err) {
            return;
        }
    }
}
