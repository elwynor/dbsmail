/*****************************************************************************
 *                                                                          *
 *   DBSMail - FidoNet mailer / tosser for Worldgroup               v2.10e  *
 *                                                                          *
 *   DBSRAR.C - RAR archives: headers, stored members, the glue             *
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

/* Two file formats share the name.  RAR 1.5 to 4.x (blocks with 16-bit
   header sums, "unpack version" 15 to 36) and RAR 5.x and later (blocks with
   32-bit sums and variable-length numbers).  A bundle is read a member at a
   time: the header, then the packed data into memory, then the decoder.
   Refused, and left for BADARC: RAR 1.x members, passworded members and
   headers, volumes, members whose size or sum is not given, and anything the
   decoders do not accept.
*/

#include <stdlib.h>
#include <string.h>

#include "DBSTYPES.H"
#include "DBSZIP.H"
#include "DBSRAR.H"

#define MAXWIN   (64UL*1024UL*1024UL)   /* the largest window we allow     */
#define MAXHDR   4096U                  /* the largest header we read      */

#define DEC_NONE 0
#define DEC_20   20
#define DEC_29   29
#define DEC_50   50

struct rar {
    INT ver;                            /* 4 or 5                          */
    LONG pos;                           /* where the next block starts     */
    INT begun;                          /* the archive header was read     */
    INT bad;                            /* a solid chain broke             */
    INT dec;                            /* which decoder holds state       */
    VOID *st;                           /* ... its state                   */
    ULONG dict;                         /* ... and the dictionary of RAR 5 */
    UCHAR hdr[MAXHDR];
};

struct member {                         /* one file in the archive         */
    CHAR name[260];
    ULONG pack, unpack, crc;
    LONG data;                          /* where its packed data starts    */
    INT dir;
    INT solid;
    INT stored;
    INT unp;                            /* 20, 29 or 50                    */
    ULONG dict;
};

static ULONG
le32(const UCHAR *p)
{
    return((ULONG)p[0] | ((ULONG)p[1] << 8) | ((ULONG)p[2] << 16)
           | ((ULONG)p[3] << 24));
}

static UINT
le16(const UCHAR *p)
{
    return((UINT)p[0] | ((UINT)p[1] << 8));
}

static ULONG
sum32(const UCHAR *p, UINT n)           /* the usual CRC-32                */
{
    return(dbsZipCrc32(0xFFFFFFFFUL,p,n) ^ 0xFFFFFFFFUL);
}

static VOID
release(struct rar *r)
{
    if (r->st != NULL) {
        if (r->dec == DEC_20) {
            dbsRar20Free(r->st);
        }
        else if (r->dec == DEC_29) {
            dbsRar29Free(r->st);
        }
        else if (r->dec == DEC_50) {
            dbsRar50Free(r->st);
        }
    }
    r->st=NULL;
    r->dec=DEC_NONE;
}

VOID
dbsRarFree(struct dbszip *z)
{
    struct rar *r=(struct rar *)z->ext;

    if (r != NULL) {
        release(r);
        free(r);
        z->ext=NULL;
    }
}

/* a variable-length number: seven bits at a time, low bytes first */
static INT
vint(const UCHAR *p, const UCHAR *end, ULONG *v, UINT *used)
{
    UINT shift=0, n=0;
    ULONG r=0;

    while (p+n < end && n < 5) {
        UINT b=p[n++];

        r|=(ULONG)(b & 0x7F) << shift;
        if (!(b & 0x80)) {
            *v=r;
            *used=n;
            return(1);
        }
        shift+=7;
    }
    return(0);
}

/*--- reading the headers ---------------------------------------------------*/

/* RAR 1.5 - 4.x.  1: a member (m), 0: the end, -1: damaged or refused. */
static INT
member4(struct dbszip *z, struct rar *r, struct member *m)
{
    UCHAR b[7];
    UINT type, flags, size, nlen;
    ULONG add;
    const UCHAR *h;

    for ( ; ; ) {
        if (fseek(z->fp,r->pos,SEEK_SET) != 0) {
            return(-1);
        }
        if (fread(b,1,7,z->fp) != 7) {
            return(r->begun ? 0 : -1);
        }
        type=b[2];
        flags=le16(b+3);
        size=le16(b+5);
        if (size < 7 || size > MAXHDR) {
            return(-1);
        }
        memcpy(r->hdr,b,7);
        if (size > 7 && fread(r->hdr+7,1,size-7,z->fp) != size-7) {
            return(-1);
        }
        h=r->hdr;
        if ((sum32(h+2,size-2) & 0xFFFFU) != le16(h)) {
            return(-1);
        }
        add=0;
        if (type == 0x74 || type == 0x7A) {
            if (size < 32) {
                return(-1);
            }
            add=le32(h+7);              /* the packed size                 */
        }
        else if (flags & 0x8000U) {
            if (size < 11) {
                return(-1);
            }
            add=le32(h+7);
        }
        if (type == 0x73) {             /* the archive header              */
            if (flags & 0x0081U) {      /* volume, passworded headers      */
                return(-1);
            }
            r->begun=1;
            r->bad=0;
            r->pos+=size;
            continue;
        }
        if (type == 0x7B) {             /* end of archive                  */
            return(0);
        }
        if (type != 0x74) {             /* comments and the like           */
            r->pos+=(LONG)size+(LONG)add;
            continue;
        }
        /* a file */
        if (flags & 0x0107U) {          /* split, passworded, big size     */
            return(-1);
        }
        nlen=le16(h+26);
        if (size < 32U+nlen || nlen >= sizeof(m->name)) {
            return(-1);
        }
        m->pack=add;
        m->unpack=le32(h+11);
        m->crc=le32(h+16);
        m->unp=h[24];
        m->solid=(flags & 0x10U) != 0;
        m->dir=(flags & 0xE0U) == 0xE0U;
        m->stored=h[25] == 0x30;
        if (!m->stored && (h[25] < 0x31 || h[25] > 0x35)) {
            return(-1);
        }
        if (!m->stored && !m->dir) {
            if (m->unp == 20 || m->unp == 26) {
                m->unp=20;
            }
            else if (m->unp == 29 || m->unp == 36) {
                m->unp=29;
            }
            else {
                return(-1);             /* RAR 1.x, or a later one         */
            }
        }
        memcpy(m->name,h+32,nlen);
        m->name[nlen]='\0';            /* a Unicode form after a NUL is   */
                                        /* ignored: the name stops there   */
        m->dict=0;
        m->data=r->pos+(LONG)size;
        r->pos=m->data+(LONG)m->pack;
        return(1);
    }
}

/* RAR 5.x */
static INT
member5(struct dbszip *z, struct rar *r, struct member *m)
{
    UCHAR b[16];
    ULONG hsize, type, flags, extra, data, v;
    UINT n, k;
    const UCHAR *h, *end;

    for ( ; ; ) {
        if (fseek(z->fp,r->pos,SEEK_SET) != 0) {
            return(-1);
        }
        n=(UINT)fread(b,1,sizeof(b),z->fp);
        if (n < 6) {
            return(r->begun ? 0 : -1);
        }
        if (!vint(b+4,b+n,&hsize,&k) || hsize < 2 || hsize > MAXHDR) {
            return(-1);
        }
        if (fseek(z->fp,r->pos+4+(LONG)k,SEEK_SET) != 0
         || fread(r->hdr,1,hsize,z->fp) != hsize) {
            return(-1);
        }
        {
            UCHAR t[5+MAXHDR];
            ULONG want=le32(b);

            memcpy(t,b+4,k);
            memcpy(t+k,r->hdr,hsize);
            if (sum32(t,k+(UINT)hsize) != want) {
                return(-1);
            }
        }
        h=r->hdr;
        end=h+hsize;
        if (!vint(h,end,&type,&n)) {
            return(-1);
        }
        h+=n;
        if (!vint(h,end,&flags,&n)) {
            return(-1);
        }
        h+=n;
        extra=data=0;
        if (flags & 1) {
            if (!vint(h,end,&extra,&n)) {
                return(-1);
            }
            h+=n;
        }
        if (flags & 2) {
            if (!vint(h,end,&data,&n)) {
                return(-1);
            }
            h+=n;
        }
        if (type == 1) {                /* the archive header              */
            if (!vint(h,end,&v,&n) || (v & 3)) {
                return(-1);             /* volumes                         */
            }
            r->begun=1;
            r->bad=0;
            r->pos+=4+(LONG)k+(LONG)hsize+(LONG)data;
            continue;
        }
        if (type == 5) {
            return(0);
        }
        if (type == 4) {                /* headers are encrypted           */
            return(-1);
        }
        if (type != 2) {                /* service blocks                  */
            r->pos+=4+(LONG)k+(LONG)hsize+(LONG)data;
            continue;
        }
        if (flags & 0x0C) {             /* split over volumes              */
            return(-1);
        }
        {
            ULONG ff, size, ci, nlen;

            if (!vint(h,end,&ff,&n)) {
                return(-1);
            }
            h+=n;
            if (!vint(h,end,&size,&n)) {
                return(-1);
            }
            h+=n;
            if (!vint(h,end,&v,&n)) {   /* attributes                      */
                return(-1);
            }
            h+=n;
            if (ff & 2) {
                h+=4;
            }
            m->crc=0;
            if (ff & 4) {
                if (h+4 > end) {
                    return(-1);
                }
                m->crc=le32(h);
                h+=4;
            }
            if (!vint(h,end,&ci,&n)) {
                return(-1);
            }
            h+=n;
            if (!vint(h,end,&v,&n)) {   /* host system                     */
                return(-1);
            }
            h+=n;
            if (!vint(h,end,&nlen,&n)) {
                return(-1);
            }
            h+=n;
            if (h+nlen > end || nlen >= sizeof(m->name)) {
                return(-1);
            }
            memcpy(m->name,h,nlen);
            m->name[nlen]='\0';
            m->dir=(ff & 1) != 0;
            m->pack=data;
            m->unpack=size;
            m->solid=(ci & 0x40U) != 0;
            m->stored=((ci >> 7) & 7) == 0;
            m->unp=50;
            if (!m->dir && ((ff & 8) || !(ff & 4)
                || (!m->stored && (ci & 0x3F) > 1))) {
                return(-1);
            }
            {
                ULONG base=0x20000UL << ((ci >> 10) & 15);

                m->dict=base;
                if ((ci & 0x3F) == 1) {
                    m->dict+=(base >> 5)*((ci >> 15) & 31);
                }
            }
        }
        m->data=r->pos+4+(LONG)k+(LONG)hsize;
        r->pos=m->data+(LONG)m->pack;
        return(1);
    }
}

/*--- the members -----------------------------------------------------------*/

static INT
unstore(struct dbszip *z, const struct member *m)
{
    UCHAR buf[512];
    ULONG left=m->unpack;

    if (m->pack != m->unpack || fseek(z->fp,m->data,SEEK_SET) != 0) {
        return(0);
    }
    while (left > 0 && !z->err) {
        UINT n=left > sizeof(buf) ? (UINT)sizeof(buf) : (UINT)left, i;

        if (fread(buf,1,n,z->fp) != n) {
            return(0);
        }
        for (i=0 ; i < n ; i++) {
            dbsZipPut(z,buf[i]);
        }
        left-=n;
    }
    return(!z->err);
}

static INT
unpack(struct dbszip *z, struct rar *r, const struct member *m)
{
    UCHAR *in, *out;
    ULONG i;
    INT ok=0, solid;

    if (m->pack > DBS_ZMAXOUT || m->unpack > DBS_ZMAXOUT
     || fseek(z->fp,m->data,SEEK_SET) != 0) {
        return(0);
    }
    solid=m->solid && r->dec == m->unp && !r->bad;
    if (m->solid && !solid) {
        return(0);                      /* its earlier members are missing */
    }
    if (r->dec != m->unp || (m->unp == 50 && !solid && r->dict != m->dict)) {
        release(r);
        r->dict=m->dict;
        if (m->unp == 20) {
            r->st=dbsRar20New(MAXWIN);
        }
        else if (m->unp == 29) {
            r->st=dbsRar29New(MAXWIN);
        }
        else {
            r->st=dbsRar50New(m->dict,MAXWIN);
        }
        if (r->st == NULL) {
            return(0);
        }
        r->dec=m->unp;
    }
    in=(UCHAR *)malloc(m->pack+1);
    out=(UCHAR *)malloc(m->unpack+1);
    if (in == NULL || out == NULL
     || fread(in,1,m->pack,z->fp) != m->pack) {
        goto done;
    }
    if (m->unp == 20) {
        ok=dbsRar20Run(r->st,in,m->pack,out,m->unpack,solid);
    }
    else if (m->unp == 29) {
        ok=dbsRar29Run(r->st,in,m->pack,out,m->unpack,solid);
    }
    else {
        ok=dbsRar50Run(r->st,in,m->pack,out,m->unpack,solid);
    }
    if (ok) {
        for (i=0 ; i < m->unpack && !z->err ; i++) {
            dbsZipPut(z,out[i]);
        }
    }
    else {
        r->bad=1;                       /* a solid chain cannot go on      */
    }
done:
    free(in);
    free(out);
    return(ok && !z->err);
}

INT
dbsRarNext(struct dbszip *z, const CHAR *dir)
{
    struct rar *r;
    struct member *m;
    INT rc, ok;

    if (z->left == 0) {
        return(0);
    }
    if (strlen(dir) > 130) {
        return(-1);
    }
    if ((r=(struct rar *)z->ext) == NULL) {
        UCHAR sig[8];

        if ((r=(struct rar *)calloc(1,sizeof(struct rar))) == NULL) {
            return(-1);
        }
        z->ext=r;
        if (fseek(z->fp,0L,SEEK_SET) != 0 || fread(sig,1,8,z->fp) != 8) {
            return(-1);
        }
        r->ver=sig[6] == 1 ? 5 : 4;
        r->pos=r->ver == 5 ? 8L : 7L;
    }
    if ((m=(struct member *)malloc(sizeof(struct member))) == NULL) {
        return(-1);
    }
    do {
        rc=r->ver == 5 ? member5(z,r,m) : member4(z,r,m);
    } while (rc == 1 && m->dir);
    if (rc != 1) {
        free(m);
        z->left=0;
        return(rc);
    }
    if (!dbsZipFits(z,m->name,(INT)strlen(m->name))
     || m->unpack > DBS_ZMAXOUT || !dbsZipBegin(z,dir)) {
        free(m);
        return(-1);
    }
    z->crc16=0;
    z->rle=0;
    ok=m->stored ? unstore(z,m) : unpack(z,r,m);
    dbsZipEnd(z);
    if (!ok || z->err || (ULONG)z->total != m->unpack
     || (z->crc ^ 0xFFFFFFFFUL) != m->crc) {
        remove(z->tmp);
        z->tmp[0]='\0';
        free(m);
        return(-1);
    }
    rc=dbsZipDeliver(dir,z->tmp,m->name);
    z->tmp[0]='\0';
    free(m);
    return(rc);
}
