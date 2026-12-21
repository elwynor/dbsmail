/****************************************************************************
 *                                                                          *
 *   DBSMail - FidoNet mailer / tosser for Worldgroup               v2.10d  *
 *                                                                          *
 *   DBSLHA.C - unpacking LHA / LHARC (.LZH) mail bundles                   *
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
   Header levels 0, 1 and 2 are read.  Methods: -lh0- (stored), -lh1-
   (adaptive Huffman) and -lh5- (the block coder shared with ARJ).  -lh4-, -lh6-,
   -lh7- and the old -lz?- methods are refused.
   Folder entries are skipped.  Names with a path are refused.
   The rules of DBSZIP.C apply (temporary file first, CRC checked, nothing
   overwritten, plain 8.3 .PKT names only).
*/

#include <stdio.h>
#include <string.h>
#include "DBSZIP.H"

#define LH_N          4096              /* -lh1- window                    */
#define LH_F          60                /* longest match                   */
#define LH_THRESH     2
#define LH_NCHAR      (256-LH_THRESH+LH_F)
#define LH_T          (LH_NCHAR*2-1)    /* nodes of the tree               */
#define LH_R          (LH_T-1)          /* the root                        */
#define LH_MAXFREQ    0x8000U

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
 * The -lh1- tree lives where the other formats keep their LZW prefixes.
 */
#define FREQ(z)   ((USHORT *)(z)->lzprefix)
#define SON(z)    ((SHORT *)((z)->lzprefix+LH_T+1))
#define PRNT(z)   ((SHORT *)((z)->lzprefix+2*LH_T+1))

static VOID
starttree(struct dbszip *z)
{
    USHORT *freq=FREQ(z);
    SHORT *son=SON(z), *prnt=PRNT(z);
    INT i, j;

    for (i=0 ; i < LH_NCHAR ; i++) {
        freq[i]=1;
        son[i]=(SHORT)(i+LH_T);
        prnt[i+LH_T]=(SHORT)i;
    }
    for (i=0, j=LH_NCHAR ; j <= LH_R ; i+=2, j++) {
        freq[j]=(USHORT)(freq[i]+freq[i+1]);
        son[j]=(SHORT)i;
        prnt[i]=prnt[i+1]=(SHORT)j;
    }
    freq[LH_T]=0xFFFF;
    prnt[LH_R]=0;
}

static VOID
reconst(struct dbszip *z)
{
    USHORT *freq=FREQ(z), f;
    SHORT *son=SON(z), *prnt=PRNT(z);
    INT i, j, k, l;

    for (i=j=0 ; i < LH_T ; i++) {      /* keep the leaves, halve them     */
        if (son[i] >= LH_T) {
            freq[j]=(USHORT)((freq[i]+1)/2);
            son[j]=son[i];
            j++;
        }
    }
    for (i=0, j=LH_NCHAR ; j < LH_T ; i+=2, j++) {
        k=i+1;
        f=(USHORT)(freq[i]+freq[k]);
        freq[j]=f;
        for (k=j-1 ; f < freq[k] ; k--) {
        }
        k++;
        l=(j-k)*2;
        memmove(&freq[k+1],&freq[k],(UINT)l);
        freq[k]=f;
        memmove(&son[k+1],&son[k],(UINT)l);
        son[k]=(SHORT)i;
    }
    for (i=0 ; i < LH_T ; i++) {
        if ((k=son[i]) >= LH_T) {
            prnt[k]=(SHORT)i;
        }
        else {
            prnt[k]=prnt[k+1]=(SHORT)i;
        }
    }
}

static VOID
update(struct dbszip *z, INT c)
{
    USHORT *freq=FREQ(z);
    SHORT *son=SON(z), *prnt=PRNT(z);
    UINT k;
    INT i, j, l;

    if (freq[LH_R] == LH_MAXFREQ) {
        reconst(z);
    }
    c=prnt[c+LH_T];
    do {
        k=++freq[c];
        if (k > freq[l=c+1]) {          /* out of order: swap with a peer  */
            while (k > freq[++l]) {
            }
            l--;
            freq[c]=freq[l];
            freq[l]=(USHORT)k;
            i=son[c];
            prnt[i]=(SHORT)l;
            if (i < LH_T) {
                prnt[i+1]=(SHORT)l;
            }
            j=son[l];
            son[l]=(SHORT)i;
            prnt[j]=(SHORT)c;
            if (j < LH_T) {
                prnt[j+1]=(SHORT)c;
            }
            son[c]=(SHORT)j;
            c=l;
        }
    } while ((c=prnt[c]) != 0);
}

/*
 * The upper six bits of a position: 64 codes of 3 to 8 bits, in the order of
 * their lengths (1 of 3 bits, 3 of 4, 8 of 5, 12 of 6, 24 of 7, 16 of 8).
 */
static UINT
position(struct dbszip *z)
{
    static const UCHAR count[9]={0,0,0,1,3,8,12,24,16};
    UINT code=0, first=0, index=0;
    INT len;

    for (len=1 ; len <= 8 ; len++) {
        code=(code << 1)|dbsZipMsb(z,1);
        if (code-first < count[len]) {
            return(((index+(code-first)) << 6)|dbsZipMsb(z,6));
        }
        index+=count[len];
        first=(first+count[len]) << 1;
    }
    z->err=1;
    return(0);
}

/*
 * unlh1 - -lh1-: adaptive Huffman codes for literals and lengths
 */
static VOID
unlh1(struct dbszip *z, ULONG origsize)
{
    SHORT *son=SON(z);
    INT c;
    UINT len, dist;

    z->bitbuf=0;
    z->bitcnt=0;
    memset(z->window,' ',DBS_ZWINDOW);  /* the window starts out as spaces */
    starttree(z);
    while ((ULONG)z->total+z->wpos < origsize && !z->err) {
        c=son[LH_R];
        while (c < LH_T) {
            c=son[c+(INT)dbsZipMsb(z,1)];
            if (z->err) {
                return;
            }
        }
        c-=LH_T;
        update(z,c);
        if (c < 256) {
            dbsZipPut(z,c);
            continue;
        }
        len=(UINT)(c-255+LH_THRESH);
        dist=position(z)+1;
        if (z->err || dist > LH_N) {
            z->err=1;
            return;
        }
        while (len-- > 0 && !z->err) {
            dbsZipPut(z,z->window[(z->wpos-dist)&(DBS_ZWINDOW-1)]);
        }
    }
}

/*
 * dbsLhaNext - unpack the next member of an LZH archive
 */
INT
dbsLhaNext(struct dbszip *z,    /* archive state                           */
           const CHAR *dir)     /* folder to unpack into                   */
{
    UCHAR *hb=z->arjhdr;
    UINT size, nlen, n, i, ext, level, sum;
    ULONG csize, length, extlen;
    UINT crc;
    CHAR name[14];
    INT c, method, isdir, gotnam;
    UCHAR w[2];

    if (z->left == 0) {
        return(0);
    }
    if (strlen(dir) > 130 || fseek(z->fp,z->dirpos,SEEK_SET) != 0) {
        return(-1);
    }
    for ( ; ; ) {
        if ((c=fgetc(z->fp)) == EOF || c == 0) {
            z->left=0;                  /* the end (some omit the mark)    */
            return(0);
        }
        if (fread(hb+1,1,20,z->fp) != 20) {
            return(-1);
        }
        hb[0]=(UCHAR)c;
        level=hb[20];
        if (level > 2 || hb[2] != '-' || hb[6] != '-') {
            return(-1);
        }
        csize=get32(hb+7);
        length=get32(hb+11);
        gotnam=0;
        extlen=0;
        isdir=0;
        if (level < 2) {
            size=hb[0]+2U;              /* 2 bytes of the header's own     */
            if (size < 24 || size > 300
             || fread(hb+21,1,size-21,z->fp) != size-21) {
                return(-1);
            }
            for (sum=0, i=2 ; i < size ; i++) {
                sum+=hb[i];
            }
            if ((sum&0xFF) != hb[1]) {
                return(-1);
            }
            nlen=hb[21];
            if (22+nlen+2 > size || nlen > 12) {
                return(-1);
            }
            memcpy(name,hb+22,nlen);
            name[nlen]='\0';
            crc=get16(hb+22+nlen);
            gotnam=1;
            if (level == 1) {           /* extended headers: skipped       */
                ext=get16(hb+size-2);   /* the first one's size ends this  */
                while (ext != 0) {
                    if (ext < 3 || fseek(z->fp,(LONG)ext-2L,SEEK_CUR) != 0
                     || extlen+ext > csize || fread(w,1,2,z->fp) != 2) {
                        return(-1);
                    }
                    extlen+=ext;
                    ext=get16(w);
                }
                csize-=extlen;
            }
        }
        else {
            size=get16(hb);
            if (size < 26 || size > 2000
             || fread(hb+21,1,size-21,z->fp) != size-21) {
                return(-1);
            }
            crc=get16(hb+21);
            i=24;                       /* extended headers up to the end  */
            while (i+2 <= size && (ext=get16(hb+i)) != 0) {
                if (ext < 3 || i+ext > size) {
                    return(-1);
                }
                if (hb[i+2] == 0x01 && ext-3 <= 12) {
                    nlen=ext-3;
                    memcpy(name,hb+i+3,nlen);
                    name[nlen]='\0';
                    gotnam=1;
                }
                else if (hb[i+2] == 0x02 && ext > 3) {
                    isdir=2;            /* a path: not a plain name        */
                }
                i+=ext;
            }
        }
        z->dirpos=ftell(z->fp)+(LONG)csize;    /* the next header          */
        if (hb[3] == 'l' && hb[4] == 'h' && hb[5] == 'd') {
            if (fseek(z->fp,z->dirpos,SEEK_SET) != 0) {
                return(-1);
            }
            continue;                   /* a folder                        */
        }
        break;
    }
    method=-1;
    if (hb[3] == 'l' && hb[4] == 'h' && hb[5] >= '0' && hb[5] <= '7') {
        method=hb[5]-'0';
    }
    if (!gotnam || isdir || (method != 0 && method != 1 && method != 5)
     || csize > DBS_ZMAXOUT || length > DBS_ZMAXOUT
     || !dbsZipFits(z,name,(INT)strlen(name))) {
        return(-1);
    }
    z->crc16=1;
    z->rle=0;
    if (fseek(z->fp,z->dirpos-(LONG)csize,SEEK_SET) != 0
     || !dbsZipBegin(z,dir)) {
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
        unlh1(z,length);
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
    return(c);
}
