/****************************************************************************
 *                                                                          *
 *   DBSMail - FidoNet mailer / tosser for Worldgroup               v2.10e  *
 *                                                                          *
 *   DBSSQZ.C - unpacking SQZ mail bundles                                  *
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
   Methods 0 (stored) and 1 to 4 (Lempel-Ziv with Huffman codes, the same
   family as LHA and ARJ with its own block and length coding).  Entries
   with an odd method byte (passworded), folders and labels are not read.
   The rules of DBSZIP.C apply (temporary file first, CRC checked, nothing
   overwritten, plain 8.3 .PKT names only).
*/

#include <stdio.h>
#include <string.h>
#include "DBSZIP.H"

#define SQZ_NC        511               /* literal and length codes        */
#define SQZ_NT        19                /* code lengths of those           */
#define SQZ_NP        31                /* distance codes                  */
#define SQZ_DIC       32768U            /* how far back a match may point  */

static const USHORT lenbase[32]={       /* longer matches, methods 3 and 4 */
    0,1,2,3,4,5,6,7,8,10,12,14,16,20,24,28,
    32,40,48,56,64,80,96,112,128,160,192,224,256,320,384,448
};
static const UCHAR lenbits[32]={
    0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,
    3,3,3,3,4,4,4,4,5,5,5,5,6,6,6,6
};
static const USHORT dbase1[16]={        /* distances, methods 1 and 3      */
    0,1,2,4,8,16,32,64,128,256,512,1024,2048,4096,8192,16384
};
static const UCHAR dbits1[16]={
    0,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14
};
static const USHORT dbase2[31]={        /* distances, methods 2 and 4      */
    0,1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,
    1537,2049,3073,4097,6145,8193,12289,16385,24577
};
static const UCHAR dbits2[31]={
    0,0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13
};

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
 * readclens - the lengths of the literal and length codes
 *             Returns the one symbol or -1, as dbsZipLens does.
 */
static INT
readclens(struct dbszip *z, UCHAR *len, INT ptsingle)
{
    INT n, i, c, d;

    n=(INT)dbsZipMsb(z,9);
    if (n == 0) {
        return((INT)dbsZipMsb(z,9));
    }
    if (n > SQZ_NC) {
        z->err=1;
        return(-1);
    }
    for (i=0 ; i < SQZ_NC ; i++) {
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
            c=20;
            do {
                d=(INT)dbsZipMsb(z,7);
                c+=d;
            } while (d == 0x7F && c < 2*SQZ_NC && !z->err);
        }
        while (c-- > 0 && i < SQZ_NC) {
            len[i++]=0;
        }
    }
    if (!dbsZipMake(&z->dist,len,SQZ_NC)) {
        z->err=1;
    }
    return(-1);
}

/*
 * unsqueeze - methods 1 to 4
 */
static VOID
unsqueeze(struct dbszip *z, ULONG origsize, INT method)
{
    UINT block=0, dist, len;
    ULONG left;
    INT c, d, csingle=-1, psingle=-1, tsingle;

    z->bitbuf=0;
    z->bitcnt=0;
    memset(z->window,0,DBS_ZWINDOW);    /* SQZ starts with zeros, and 64   */
    memset(z->window+DBS_ZWINDOW-64,' ',64); /* spaces just before the file */
    while ((ULONG)z->total+z->wpos < origsize && !z->err) {
        if (block == 0) {
            block=dbsZipMsb(z,14);
            tsingle=dbsZipLens(z,&z->lit,SQZ_NT,5,3);
            csingle=readclens(z,z->arjhdr,tsingle);
            psingle=dbsZipLens(z,&z->lit,SQZ_NP,5,-1);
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
        if (method <= 2) {
            len=(UINT)c;
            if (len >= 0x1C0) {
                len=0x1C0+((len-0x1C0) << 1)+dbsZipMsb(z,1);
            }
        }
        else {
            c-=256;
            if (c >= 32) {
                z->err=1;
                return;
            }
            len=0x100+lenbase[c]+(lenbits[c] ? dbsZipMsb(z,lenbits[c]) : 0);
        }
        len-=0xFD;                      /* at least 3                      */
        d=dbsZipDec(z,&z->lit,psingle);
        if ((method & 1) != 0) {
            if (d > 15) {
                z->err=1;
                return;
            }
            dist=dbase1[d]+(dbits1[d] ? dbsZipMsb(z,dbits1[d]) : 0);
        }
        else {
            if (d > 30) {
                z->err=1;
                return;
            }
            dist=dbase2[d]+(dbits2[d] ? dbsZipMsb(z,dbits2[d]) : 0);
        }
        left=origsize-((ULONG)z->total+z->wpos);
        if ((ULONG)len > left) {        /* the last match may run on past  */
            len=(UINT)left;             /* the end of the file             */
        }
        dbsZipCopy(z,len,dist+1,SQZ_DIC,1);
    }
}

/*
 * dbsSqzNext - unpack the next member of an SQZ archive
 */
INT
dbsSqzNext(struct dbszip *z,    /* archive state                           */
           const CHAR *dir)     /* folder to unpack into                   */
{
    UCHAR w[3], hb[40];
    UINT size, method, nlen, n, sum;
    ULONG csize, length, crc;
    CHAR name[14];
    INT c;
    LONG k;

    if (z->left == 0) {
        return(0);
    }
    if (strlen(dir) > 130 || fseek(z->fp,z->dirpos,SEEK_SET) != 0) {
        return(-1);
    }
    for ( ; ; ) {
        if (fread(w,1,1,z->fp) != 1) {
            return(-1);
        }
        size=w[0];
        if (size == 0) {
            z->left=0;                  /* the end of the archive          */
            return(0);
        }
        if (size <= 18) {               /* a record of its own: skipped    */
            if (fread(w+1,1,2,z->fp) != 2
             || fseek(z->fp,(LONG)get16(w+1),SEEK_CUR) != 0) {
                return(-1);
            }
            continue;
        }
        if (size > 30 || fread(w+1,1,1,z->fp) != 1
         || fread(hb,1,size,z->fp) != size) {
            return(-1);
        }
        for (sum=0, n=0 ; n < size ; n++) {
            sum+=hb[n];
        }
        if ((sum&0xFF) != w[1]) {
            return(-1);
        }
        method=hb[0];
        csize=get32(hb+1);
        length=get32(hb+5);
        crc=get32(hb+14);
        k=ftell(z->fp);
        z->dirpos=k+(LONG)csize;        /* the next entry                  */
        if ((hb[13]&0x18) != 0) {       /* folder, label: nothing to take  */
            if (fseek(z->fp,z->dirpos,SEEK_SET) != 0) {
                return(-1);
            }
            continue;
        }
        break;
    }
    nlen=size-18;
    if (nlen > 12 || method > 4 || csize > DBS_ZMAXOUT || length > DBS_ZMAXOUT) {
        return(-1);
    }
    memcpy(name,hb+18,nlen);
    name[nlen]='\0';
    if (!dbsZipFits(z,name,(INT)nlen)) {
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
        for (k=(LONG)csize ; k > 0 && !z->err ; k--) {
            if ((c=dbsZipByte(z)) < 0) {
                z->err=1;
                break;
            }
            dbsZipPut(z,c);
        }
    }
    else {
        unsqueeze(z,length,(INT)method);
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
