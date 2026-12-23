/****************************************************************************
 *                                                                          *
 *   DBSMail - FidoNet mailer / tosser for Worldgroup               v2.10e  *
 *                                                                          *
 *   DBSARJ.C - unpacking ARJ mail bundles                                  *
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
   Written from the published ARJ technical note.  Methods 0 (stored),
   1 to 3 (Lempel-Ziv with Huffman codes) and 4 (the fast method) are read;
   passworded, split, directory and label entries are not.
   The rules of DBSZIP.C apply (temporary file first, CRC checked, nothing
   overwritten, plain 8.3 .PKT names only).
*/

#include <stdio.h>
#include <string.h>
#include "DBSZIP.H"

#define ARJ_MAXHDR    2600U             /* largest basic header            */
#define ARJ_DICSIZ    26624U            /* how far back a match may point  */
#define ARJ_THRESH    3                 /* shortest match                  */
#define ARJ_NC        510               /* literal and length codes        */
#define ARJ_NT        19                /* code lengths of those           */
#define ARJ_NP        16                /* distance codes                  */

#define ARJ_GARBLED   0x01
#define ARJ_VOLUME    0x04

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
 * dbsZipMsb - the next n bits, most significant first (n up to 16)
 */
UINT
dbsZipMsb(struct dbszip *z, INT n)
{
    INT c;

    while (z->bitcnt < n) {
        if ((c=dbsZipByte(z)) < 0) {
            z->err=1;
            c=0;
        }
        z->bitbuf=((z->bitbuf << 8)|(ULONG)c)&0xFFFFFFUL;
        z->bitcnt+=8;
    }
    z->bitcnt-=n;
    return((UINT)((z->bitbuf >> z->bitcnt)&((1UL << n)-1)));
}

/*
 * maketable - canonical codes from their lengths; 0 if they cannot be right
 */
INT
dbsZipMake(struct dbshuff *h, const UCHAR *length, INT n)
{
    SHORT offs[18];
    INT sym, len, left;

    for (len=0 ; len <= 16 ; len++) {
        h->count[len]=0;
    }
    for (sym=0 ; sym < n ; sym++) {
        h->count[length[sym]]++;
    }
    for (left=1, len=1 ; len <= 16 ; len++) {
        left<<=1;
        left-=h->count[len];
        if (left < 0) {
            return(0);                  /* more codes than there is room   */
        }
    }
    for (offs[1]=0, len=1 ; len <= 16 ; len++) {
        offs[len+1]=offs[len]+h->count[len];
    }
    for (sym=0 ; sym < n ; sym++) {
        if (length[sym] != 0) {
            h->symbol[offs[length[sym]]++]=(SHORT)sym;
        }
    }
    return(1);
}

/*
 * decode - the next symbol of a table; a table of one symbol takes no bits
 */
INT
dbsZipDec(struct dbszip *z, const struct dbshuff *h, INT single)
{
    INT len, code=0, first=0, index=0, count;

    if (single >= 0) {
        return(single);
    }
    for (len=1 ; len <= 16 ; len++) {
        code|=(INT)dbsZipMsb(z,1);
        count=h->count[len];
        if (code-count < first) {
            return(h->symbol[index+(code-first)]);
        }
        index+=count;
        first+=count;
        first<<=1;
        code<<=1;
    }
    z->err=1;
    return(0);
}

/*
 * readlens - code lengths for the small tables (nn symbols, nbit bits for
 *            the count); special >= 0 names a place followed by a run of zeros
 *            Returns the symbol every code means when there is only one
 *            (no bits are used then), else -1.
 */
INT
dbsZipLens(struct dbszip *z,      /* decoder state                           */
         struct dbshuff *h,     /* table to build                          */
         INT nn,                /* symbols                                 */
         INT nbit,              /* bits of the count                       */
         INT special)           /* where a run of zeros may follow, or -1  */
{
    UCHAR len[32];
    INT n, i, c;

    n=(INT)dbsZipMsb(z,nbit);
    if (n == 0) {
        return((INT)dbsZipMsb(z,nbit));
    }
    if (n > nn) {
        z->err=1;
        return(-1);
    }
    for (i=0 ; i < nn ; i++) {
        len[i]=0;
    }
    i=0;
    while (i < n && !z->err) {
        c=(INT)dbsZipMsb(z,3);
        if (c == 7) {
            while (dbsZipMsb(z,1) != 0 && c < 16 && !z->err) {
                c++;
            }
        }
        len[i++]=(UCHAR)c;
        if (i == special) {
            c=(INT)dbsZipMsb(z,2);
            while (c-- > 0 && i < nn) {
                len[i++]=0;
            }
        }
    }
    if (!dbsZipMake(h,len,nn)) {
        z->err=1;
    }
    return(-1);
}

/*
 * readclens - the lengths of the literal and length codes, coded with the
 *             table just read.  Returns the one symbol or -1, as above.
 */
static INT
readclens(struct dbszip *z,     /* decoder state                           */
          INT ptsingle)         /* single symbol of the length table, or -1*/
{
    static UCHAR len[ARJ_NC];
    INT n, i, c;

    n=(INT)dbsZipMsb(z,9);
    if (n == 0) {
        return((INT)dbsZipMsb(z,9));
    }
    if (n > ARJ_NC) {
        z->err=1;
        return(-1);
    }
    for (i=0 ; i < ARJ_NC ; i++) {
        len[i]=0;
    }
    i=0;
    while (i < n && !z->err) {
        c=dbsZipDec(z,&z->lit,ptsingle);
        if (c > 2) {
            len[i++]=(UCHAR)(c-2);
            continue;
        }
        if (c == 0) {
            c=1;
        }
        else if (c == 1) {
            c=(INT)dbsZipMsb(z,4)+3;
        }
        else {
            c=(INT)dbsZipMsb(z,9)+20;
        }
        while (c-- > 0 && i < ARJ_NC) {
            len[i++]=0;
        }
    }
    if (!dbsZipMake(&z->dist,len,ARJ_NC)) {
        z->err=1;
    }
    return(-1);
}

/*
 * copy - repeat 'len' bytes from 'dist' back
 */
VOID
dbsZipCopy(struct dbszip *z, UINT len, UINT dist, UINT dicsiz, INT spaces)
{
    if (dist > dicsiz
     || (!spaces && (ULONG)dist > (ULONG)z->total+z->wpos)) {
        z->err=1;
        return;
    }
    while (len-- > 0 && !z->err) {
        dbsZipPut(z,z->window[(z->wpos-dist)&(DBS_ZWINDOW-1)]);
    }
}

/*
 * dbsZipHufLz - blocks of Lempel-Ziv codes with Huffman coded literals,
 *               lengths and distances: ARJ methods 1 to 3, LHA -lh5- and -lh6-
 */
VOID
dbsZipHufLz(struct dbszip *z,   /* decoder state                           */
            ULONG origsize,     /* bytes to produce                        */
            INT np,             /* distance codes                          */
            INT pbit,           /* bits holding how many of them are used  */
            UINT dicsiz,        /* how far back a match may point          */
            INT spaces)         /* 1: before the start the window is spaces*/
{
    UINT block=0, dist;
    INT c, j, csingle=-1, psingle=-1, tsingle, k;

    z->bitbuf=0;
    z->bitcnt=0;
    if (spaces) {
        memset(z->window,' ',DBS_ZWINDOW);
    }
    while ((ULONG)z->total+z->wpos < origsize && !z->err) {
        if (block == 0) {
            block=dbsZipMsb(z,16);
            tsingle=dbsZipLens(z,&z->lit,ARJ_NT,5,3);
            csingle=readclens(z,tsingle);
            psingle=dbsZipLens(z,&z->lit,np,pbit,-1);
            if (block == 0) {
                z->err=1;
                return;
            }
        }
        block--;
        c=dbsZipDec(z,&z->dist,csingle);
        if (c < 256) {
            dbsZipPut(z,c);
            continue;
        }
        j=dbsZipDec(z,&z->lit,psingle);
        if (j > 1) {
            k=j-1;
            dist=(UINT)((1U << k)+dbsZipMsb(z,k));
        }
        else {
            dist=(UINT)j;
        }
        dbsZipCopy(z,(UINT)(c-(256-ARJ_THRESH)),dist+1,dicsiz,spaces);
    }
}

/*
 * wide - a number written as a run of 1 bits and then that many more bits
 */
static UINT
wide(struct dbszip *z, INT start, INT stop)
{
    UINT plus=0, pwr=1U << start, c=0;
    INT width;

    for (width=start ; width < stop ; width++) {
        if ((c=dbsZipMsb(z,1)) == 0) {
            break;
        }
        plus+=pwr;
        pwr<<=1;
    }
    if (width != 0) {
        c=dbsZipMsb(z,width);
    }
    return(c+plus);
}

/*
 * unarjfast - method 4
 */
static VOID
unarjfast(struct dbszip *z, ULONG origsize)
{
    UINT len, dist;

    z->bitbuf=0;
    z->bitcnt=0;
    while ((ULONG)z->total+z->wpos < origsize && !z->err) {
        len=wide(z,0,7);
        if (len == 0) {
            dbsZipPut(z,(INT)dbsZipMsb(z,8));
            continue;
        }
        dist=wide(z,9,13);
        dbsZipCopy(z,len+ARJ_THRESH-1,dist+1,ARJ_DICSIZ,0);
    }
}

/*
 * header - read one header at the current place; 1 good, 0 the end, -1 bad
 */
static INT
header(struct dbszip *z, UCHAR *hb, UINT *size)
{
    UCHAR w[4];
    ULONG crc;
    UINT ext;

    if (fread(w,1,4,z->fp) != 4 || w[0] != 0x60 || w[1] != 0xEA) {
        return(-1);
    }
    *size=get16(w+2);
    if (*size == 0) {
        return(0);                      /* end of the archive              */
    }
    if (*size > ARJ_MAXHDR || fread(hb,1,*size,z->fp) != *size
     || fread(w,1,4,z->fp) != 4) {
        return(-1);
    }
    crc=dbsZipCrc32(0xFFFFFFFFUL,hb,*size)^0xFFFFFFFFUL;
    if (crc != get32(w)) {
        return(-1);
    }
    for ( ; ; ) {                       /* extended headers: skipped       */
        if (fread(w,1,2,z->fp) != 2) {
            return(-1);
        }
        if ((ext=get16(w)) == 0) {
            return(1);
        }
        if (fseek(z->fp,(LONG)ext+4L,SEEK_CUR) != 0) {
            return(-1);
        }
    }
}

/*
 * dbsArjNext - unpack the next member of an ARJ archive
 */
INT
dbsArjNext(struct dbszip *z,    /* archive state                           */
           const CHAR *dir)     /* folder to unpack into                   */
{
    UCHAR *hb=z->arjhdr;
    UINT size, first, method, nlen;
    ULONG csize, length, crc;
    CHAR *name;
    INT rc, c;
    LONG n;

    if (z->left == 0) {
        return(0);
    }
    if (strlen(dir) > 130 || fseek(z->fp,z->dirpos,SEEK_SET) != 0) {
        return(-1);
    }
    if (z->dirpos == 0L) {              /* the archive's own header first  */
        if (header(z,hb,&size) != 1 || size < 30 || hb[6] != 2) {
            return(-1);
        }
        z->dirpos=ftell(z->fp);
    }
    for ( ; ; ) {
        rc=header(z,hb,&size);
        if (rc == 0) {
            z->left=0;
            return(0);
        }
        if (rc < 0 || size < 30) {
            return(-1);
        }
        first=hb[0];
        method=hb[5];
        csize=get32(hb+12);
        length=get32(hb+16);
        crc=get32(hb+20);
        z->dirpos=ftell(z->fp)+(LONG)csize;     /* the next header         */
        if (hb[6] == 3 || hb[6] == 4 || hb[6] == 5) {
            if (fseek(z->fp,z->dirpos,SEEK_SET) != 0) {
                return(-1);
            }
            continue;                   /* folder, label: nothing to take  */
        }
        break;
    }
    name=(CHAR *)hb+first;
    nlen=0;
    while (first+nlen < size && name[nlen] != '\0') {
        nlen++;
    }
    if (first+nlen >= size || nlen > 12 || csize > DBS_ZMAXOUT
     || length > DBS_ZMAXOUT || (hb[4]&(ARJ_GARBLED|ARJ_VOLUME)) != 0
     || method > 4 || (hb[6] != 0 && hb[6] != 1) || !dbsZipFits(z,name,(INT)nlen)) {
        return(-1);
    }
    z->crc16=0;
    z->rle=0;
    if (!dbsZipBegin(z,dir)) {
        return(-1);
    }
    z->inleft=(LONG)csize;
    if (method == 0) {
        if (csize != length) {
            z->err=1;
        }
        for (n=(LONG)csize ; n > 0 && !z->err ; n--) {
            if ((c=dbsZipByte(z)) < 0) {
                z->err=1;
                break;
            }
            dbsZipPut(z,c);
        }
    }
    else if (method == 4) {
        unarjfast(z,length);
    }
    else {
        dbsZipHufLz(z,length,ARJ_NP,5,ARJ_DICSIZ,0);
    }
    dbsZipEnd(z);
    if (z->err || (ULONG)z->total != length
     || (z->crc^0xFFFFFFFFUL) != crc) {
        remove(z->tmp);
        z->tmp[0]='\0';
        return(-1);
    }
    c=dbsZipDeliver(dir,z->tmp,name);
    z->tmp[0]='\0';
    return(c);
}
