/****************************************************************************
 *                                                                          *
 *   DBSMail - FidoNet mailer / tosser for Worldgroup               v2.10d  *
 *                                                                          *
 *   DBSLIM.C - unpacking LIM (LIMIT) mail bundles                          *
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
   LIMIT 1.2 archives: "LM", Ctrl-Z, version 8, four bytes and the end of
   the archive header ($80 $D1 5 0 0), then a record per file.  A record has
   a 25 byte header ($23 $F1, header length, date, attribute, system, method,
   size, packed size, CRC-32), the name and the data; the archive ends with
   five bytes (two, then 5 0 0).  Method 0 is stored, 1 is packed.

   The packed data is a sliding window of 32K and Huffman codes, in blocks
   of up to 16384 symbols.  A block starts with the code lengths (a small
   alphabet of 20 lengths first, then 297 lengths for literals and lengths,
   then 29 lengths for distances, or a preset set), the codes are given out
   from the longest length up, the larger symbol first.  Symbols below 256
   are bytes; 256 to 268 are three byte matches with a short distance;
   the rest are lengths of longer matches followed by a distance code.  A
   second 32K table remembers how far each earlier match could be extended:
   it is added to the length of a match that starts there.

   Archives with comments, directories or other records are refused.  The
   rules of DBSZIP.C apply (temporary file first, CRC checked, nothing
   overwritten, plain 8.3 .PKT names only).
*/

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "DBSZIP.H"

static ULONG
get32(const UCHAR *p)
{
    return((ULONG)p[0] | ((ULONG)p[1] << 8) | ((ULONG)p[2] << 16)
          | ((ULONG)p[3] << 24));
}

#define LM_WIN        0x8000U
#define LM_MAIN       297
#define LM_DIST       29
#define LM_PRE        20

struct lmhuff {
    USHORT cnt[17];                     /* codes of each length            */
    USHORT base[17];                    /* first code of each length       */
    USHORT start[17];                   /* where its symbols begin         */
    USHORT sym[LM_MAIN];
};

struct lim {
    UCHAR aux[LM_WIN];                  /* how far a match can be extended */
    struct lmhuff pre, main, dist;
    UCHAR len[LM_MAIN];
    ULONG bb;                           /* bit reader                      */
    INT bn;
    INT bad;
    struct dbszip *z;
};

static USHORT lmpreset[LM_DIST]={
    4,6,6,5,5,5,5,5,5,5,5,5,5,5,5,5,5,4,4,4,5,5,5,5,5,5,5,5,5
};
static USHORT lmdbase[13]={0,1,2,4,8,16,32,64,128,256,512,1024,2048};
static USHORT lmdist[LM_DIST]={
    0,1,2,4,6,8,12,16,24,32,48,64,96,128,192,256,384,512,768,1024,1536,
    2048,3072,4096,6144,8192,12288,16384,24576
};
static UCHAR lmdbits[LM_DIST]={
    0,0,1,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13
};
static UCHAR lmlbase[28]={
    4,5,6,7,8,9,10,11,12,14,16,18,20,24,28,32,36,44,52,60,68,84,100,116,
    132,164,196,228
};
static UCHAR lmlbits[28]={
    0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5
};

#ifdef __MSDOS__
static struct lim *lmmem;               /* taken once, never given back    */
#endif

/*
 * bits - the next n bits (n <= 16), the high bit first
 */
static UINT
bits(struct lim *l, INT n)
{
    INT c;
    UINT v;

    while (l->bn < n) {
        if ((c=dbsZipByte(l->z)) < 0) {
            l->bad=1;
            c=0;
        }
        l->bb=((l->bb << 8)|(ULONG)c)&0xFFFFFFUL;
        l->bn+=8;
    }
    v=(UINT)((l->bb >> (l->bn-n)) & ((1UL << n)-1UL));
    l->bn-=n;
    return(v);
}

/*
 * build - Huffman decoding tables from n code lengths; 0 if the lengths
 * leave the code space neither full nor half used
 */
static INT
build(struct lmhuff *h, const UCHAR *len, INT n)
{
    USHORT fill[17];
    ULONG sum=0;
    UINT c;
    INT i, k;

    for (k=0 ; k < 17 ; k++) {
        h->cnt[k]=0;
        fill[k]=0;
    }
    for (i=0 ; i < n ; i++) {
        if (len[i] > 16) {
            return(0);
        }
        h->cnt[len[i]]++;
    }
    h->cnt[0]=0;
    for (k=1 ; k <= 16 ; k++) {
        sum+=(ULONG)h->cnt[k] << (16-k);
    }
    if (sum != 0UL && sum != 0x8000UL && sum != 0x10000UL) {
        return(0);
    }
    c=0;
    for (k=16 ; k >= 1 ; k--) {
        h->base[k]=(USHORT)c;
        c=(c+h->cnt[k]+1U) >> 1;
    }
    c=0;
    for (k=1 ; k <= 16 ; k++) {
        h->start[k]=(USHORT)c;
        c+=h->cnt[k];
    }
    for (i=n-1 ; i >= 0 ; i--) {        /* larger symbols come first       */
        k=len[i];
        if (k != 0) {
            h->sym[h->start[k]+fill[k]]=(USHORT)i;
            fill[k]++;
        }
    }
    return(1);
}

static INT
symbol(struct lim *l, const struct lmhuff *h)
{
    UINT c=0, d;
    INT k;

    for (k=1 ; k <= 16 ; k++) {
        c=(c << 1)|bits(l,1);
        d=c-h->base[k];
        if (h->cnt[k] != 0 && c >= h->base[k] && d < h->cnt[k]) {
            return(h->sym[h->start[k]+d]);
        }
    }
    l->bad=1;
    return(0);
}

/*
 * length - one code length from the little prefix code used in the headers
 */
static INT
length(struct lim *l)
{
    UINT a=bits(l,2), v;
    INT bl;

    if (a == 1) {
        return(3);
    }
    v=bits(l,1)+2*a;
    if (v == 7) {
        bl=7;
        do {
            bl++;
        } while (bits(l,1) == 0 && !l->bad);
        v=(UINT)(bl-1);
        if (v < 13) {
            return((INT)v);
        }
        if (v == 13) {
            return(1);
        }
        return((INT)v-1);
    }
    if (v == 1) {
        return(2);
    }
    return((INT)v);
}

/*
 * tables - the code lengths at the start of a block
 */
static INT
tables(struct lim *l)
{
    UCHAR pl[LM_PRE];
    UINT first, cnt, run;
    INT i, s;

    memset(pl,0,sizeof(pl));
    first=bits(l,3);
    cnt=bits(l,4);
    pl[0]=(UCHAR)length(l);
    if (1+first+cnt > LM_PRE) {
        return(0);
    }
    for (i=1+(INT)first ; cnt > 0 ; cnt--, i++) {
        pl[i]=(UCHAR)length(l);
    }
    pl[17]=(UCHAR)length(l);
    pl[18]=(UCHAR)length(l);
    pl[19]=(UCHAR)length(l);
    if (l->bad || !build(&l->pre,pl,LM_PRE)) {
        return(0);
    }
    for (i=0 ; i < LM_MAIN && !l->bad ; ) {
        s=symbol(l,&l->pre);
        if (s <= 16) {
            l->len[i++]=(UCHAR)s;
        }
        else {
            if (s == 17) {
                run=bits(l,2)+3;
            }
            else if (s == 18) {
                run=bits(l,4)+7;
            }
            else {
                run=bits(l,7)+23;
            }
            if (i == 0 || run > (UINT)(LM_MAIN-i)) {
                return(0);
            }
            while (run-- > 0) {
                l->len[i]=l->len[i-1];
                i++;
            }
        }
    }
    if (l->bad || !build(&l->main,l->len,LM_MAIN)) {
        return(0);
    }
    if (bits(l,1)) {
        for (i=0 ; i < LM_DIST ; i++) {
            l->len[i]=(UCHAR)lmpreset[i];
        }
    }
    else {
        memset(l->len,0,LM_DIST);
        cnt=bits(l,5);
        if (cnt > LM_DIST) {
            return(0);
        }
        for (i=0 ; i < (INT)cnt && !l->bad ; i++) {
            if (bits(l,1) == 0) {
                s=(INT)bits(l,1)+4;
            }
            else {
                s=length(l);
                if (s >= 4) {
                    s+=2;
                }
            }
            l->len[i]=(UCHAR)s;
        }
    }
    return(!l->bad && build(&l->dist,l->len,LM_DIST));
}

/*
 * unpack - decode a member of 'osize' bytes into the output
 */
static INT
unpack(struct dbszip *z, struct lim *l, ULONG osize)
{
    ULONG made=0;
    UINT n, s, bx, di, src, ln, t, j;
    INT d, k;

    memset(l->aux,0,LM_WIN);
    for ( ; ; ) {
        n=bits(l,14);
        if (l->bad) {
            return(0);
        }
        if (n == 0) {
            break;
        }
        if (n > 0x4000U || !tables(l)) {
            return(0);
        }
        for ( ; n > 0 ; n--) {
            s=(UINT)symbol(l,&l->main);
            if (l->bad || z->err) {
                return(0);
            }
            di=z->wpos;
            if (s < 256) {
                if (made >= osize) {
                    return(0);
                }
                l->aux[di]=0;
                dbsZipPut(z,(INT)s);
                made++;
                continue;
            }
            k=(INT)s-256;
            if (k < 13) {
                bx=lmdbase[k];
                if (k >= 2) {
                    bx+=bits(l,k-1);
                }
                ln=3;
            }
            else {
                ln=lmlbase[k-13];
                if (lmlbits[k-13] != 0) {
                    ln=(ln+bits(l,lmlbits[k-13]))&255U;
                }
                d=symbol(l,&l->dist);
                bx=lmdist[d];
                if (lmdbits[d] != 0) {
                    bx+=bits(l,lmdbits[d]);
                }
            }
            if (l->bad) {
                return(0);
            }
            if (made < (ULONG)LM_WIN && (ULONG)bx+1UL > made) {
                return(0);              /* reaches back past the start     */
            }
            src=(di-bx-1U)&(LM_WIN-1U);
            t=ln+l->aux[src];
            if (t > 255U) {
                ln=((t&255U)-0xFCU)&255U;
            }
            else {
                ln=t;
            }
            if (ln < 3 || (ULONG)ln > osize-made) {
                return(0);
            }
            for (j=0 ; j < ln ; j++) {
                l->aux[(di+j)&(LM_WIN-1U)]=0;
            }
            for (j=0 ; j+3 < ln ; j++) {
                l->aux[(src+j)&(LM_WIN-1U)]=(UCHAR)(ln-3-j);
            }
            for (j=0 ; j < ln ; j++) {
                dbsZipPut(z,z->window[(src+j)&(LM_WIN-1U)]);
            }
            made+=ln;
        }
    }
    return(!l->bad && made == osize);
}

/*
 * dbsLimNext - unpack the next member of a LIM archive
 */
INT
dbsLimNext(struct dbszip *z,    /* archive state                           */
           const CHAR *dir)     /* folder to unpack into                   */
{
    UCHAR h[25], tail[5];
    CHAR name[16];
    ULONG hl, osize, csize, crc, flen;
    UINT nlen, i;
    LONG k;
    INT c, ok=1;
    struct lim *l;

    if (z->left == 0) {
        return(0);
    }
    if (strlen(dir) > 130 || fseek(z->fp,0L,SEEK_END) != 0) {
        return(-1);
    }
    flen=(ULONG)ftell(z->fp);
    if (z->dirpos+5L == (LONG)flen) {   /* the end of the archive          */
        if (fseek(z->fp,z->dirpos,SEEK_SET) != 0
         || fread(tail,1,5,z->fp) != 5 || tail[2] != 5 || tail[3] != 0
         || tail[4] != 0) {
            return(-1);
        }
        z->left=0;
        return(0);
    }
    if (z->dirpos+30L > (LONG)flen || fseek(z->fp,z->dirpos,SEEK_SET) != 0
     || fread(h,1,25,z->fp) != 25 || h[0] != 0x23 || h[1] != 0xF1) {
        return(-1);
    }
    hl=get32(h+2);
    osize=get32(h+13);
    csize=get32(h+17);
    crc=get32(h+21);
    if (hl < 27UL || hl > 38UL || (h[10]&0x10) || h[12] > 1
     || osize > DBS_ZMAXOUT || csize > DBS_ZMAXOUT
     || (h[12] == 0 && csize != osize)) {
        return(-1);                     /* a directory, or not ours        */
    }
    nlen=(UINT)(hl-25UL);               /* with the 0 at its end           */
    if (fread(name,1,nlen,z->fp) != nlen || name[nlen-1] != '\0') {
        return(-1);
    }
    for (i=0 ; i+1 < nlen ; i++) {
        if (name[i] == '\0') {
            return(-1);
        }
    }
    k=ftell(z->fp);
    if ((ULONG)k+csize+5UL > flen) {
        return(-1);
    }
    z->dirpos=k+(LONG)csize;            /* the next member                 */
    if (!dbsZipFits(z,name,(INT)nlen-1)) {
        return(-1);
    }
    z->crc16=0;
    z->rle=0;
    if (!dbsZipBegin(z,dir)) {
        return(-1);
    }
    z->inleft=(LONG)csize;
    if (h[12] == 0) {
        for (k=(LONG)csize ; k > 0 ; k--) {
            if ((c=dbsZipByte(z)) < 0) {
                ok=0;
                break;
            }
            dbsZipPut(z,c);
        }
    }
    else {
#ifdef __MSDOS__
        if (lmmem == NULL) {
            lmmem=(struct lim *)alczer(sizeof(struct lim));
        }
        l=lmmem;
#else
        l=(struct lim *)malloc(sizeof(struct lim));
#endif
        if (l == NULL) {
            ok=0;
        }
        else {
            l->z=z;
            l->bb=0;
            l->bn=0;
            l->bad=0;
            ok=unpack(z,l,osize);
#ifndef __MSDOS__
            free(l);
#endif
        }
    }
    dbsZipEnd(z);
    if (!ok || z->err || (ULONG)z->total != osize
     || (z->crc^0xFFFFFFFFUL) != crc) {
        remove(z->tmp);
        z->tmp[0]='\0';
        return(-1);
    }
    c=dbsZipDeliver(dir,z->tmp,name);
    z->tmp[0]='\0';
    return(c);
}
