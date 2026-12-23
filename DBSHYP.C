/****************************************************************************
 *                                                                          *
 *   DBSMail - FidoNet mailer / tosser for Worldgroup               v2.10e  *
 *                                                                          *
 *   DBSHYP.C - unpacking HYP (Hyper) mail bundles                          *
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
   Hyper 2.5 archives: a chain of records, each with a 22 byte header
   (Ctrl-Z, the method "HP" or "ST", version $25, packed size, size, date,
   checksum, attribute, name length) and the file name, then the data.  The
   checksum is a rotate-and-add over the packed bytes.

   "ST" is stored.  "HP" packs a file in blocks of up to 8191 tokens: a token
   is a byte, or a pointer to two earlier tokens.  The tokens are coded with
   an adaptive Huffman tree that is rebuilt for every block, and a block that
   filled the table hands its most used tokens to the next one.  The
   tables need two 64K areas, so the V10 build takes them from the heap; the
   16-bit build reads the stored members and refuses the packed ones.

   The rules of DBSZIP.C apply (temporary file first, checksum checked,
   nothing overwritten, plain 8.3 .PKT names only).
*/

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "DBSZIP.H"

#ifndef __MSDOS__

#define HYP_CELLS     0x2000U           /* tokens in one block             */

struct hyp {
    struct dbszip *z;
    UCHAR *ds, *es;                     /* the two 64K areas               */
    ULONG sum;                          /* checksum of the packed bytes    */
    UINT bh, bl;                        /* bit reader: byte and bits left  */
    INT pad;                            /* bytes asked for past the end    */
    INT bad;
    ULONG osize;
    UINT n;                             /* end of the block (in cells)     */
    UINT first;                         /* where the new tokens start      */
    UINT prev;                          /* last pointer token              */
    UINT next;                          /* next free tree node             */
    UINT d450f, d4511, d4513, d4515, d4517, d4519, d451b, d451d;
    UINT cx;                            /* cells marked by mark()          */
    UINT stack[0x4002];                 /* mark and expand                 */
};

static UINT
dw(struct hyp *h, UINT a)
{
    a&=0xFFFFU;
    return(h->ds[a] | ((UINT)h->ds[(a+1)&0xFFFFU] << 8));
}

static VOID
dset(struct hyp *h, UINT a, UINT v)
{
    a&=0xFFFFU;
    h->ds[a]=(UCHAR)v;
    h->ds[(a+1)&0xFFFFU]=(UCHAR)(v >> 8);
}

static UINT
ew(struct hyp *h, UINT a)
{
    a&=0xFFFFU;
    return(h->es[a] | ((UINT)h->es[(a+1)&0xFFFFU] << 8));
}

static VOID
eset(struct hyp *h, UINT a, UINT v)
{
    a&=0xFFFFU;
    h->es[a]=(UCHAR)v;
    h->es[(a+1)&0xFFFFU]=(UCHAR)(v >> 8);
}

/*
 * byte - next packed byte; the checksum counts it
 */
static INT
hbyte(struct hyp *h)
{
    INT c=dbsZipByte(h->z);

    if (c >= 0) {
        h->sum=((h->sum+(ULONG)c)&0xFFFFFFFFUL);
        h->sum=((h->sum << 1)|(h->sum >> 31))&0xFFFFFFFFUL;
    }
    return(c);
}

static UINT
bit(struct hyp *h)                      /* bits come low first             */
{
    UINT b=h->bh&1;
    INT c;

    h->bh>>=1;
    if (--h->bl == 0) {
        if ((c=hbyte(h)) < 0) {
            c=0;
            if (++h->pad > 4) {
                h->bad=1;
            }
        }
        h->bh=(UINT)c;
        h->bl=8;
    }
    return(b);
}

/*
 * num - a value from 0 to max, coded with as few bits as will tell
 */
static UINT
num(struct hyp *h, UINT max)
{
    UINT cx=1, ax=1;

    for ( ; ; ) {
        if (bit(h) == 0) {
            ax^=cx;
        }
        cx<<=1;
        ax|=cx;
        if (ax > max || cx > 0x10000UL) {
            break;
        }
    }
    return(ax^cx);
}

/*
 * newnode - add a node to the tree (the node is found by its address)
 */
static UINT
newnode(struct hyp *h)
{
    UINT di=h->next, bx, t;

    bx=(di-2)&0xFFFFU;
    dset(h,di+0x6004U,bx);
    dset(h,di+0x6006U,bx);
    dset(h,di+0xC40AU,2);
    bx=(ew(h,0xC326U)+1)&0xFFFFU;
    dset(h,di+0x9208U,bx);
    t=dw(h,di+0x9204U);
    dset(h,di+0x9204U,di);
    dset(h,di+0x9206U,t);
    eset(h,t+0x818FU,di);
    bx=dw(h,di+0xC406U);
    dset(h,di+0xC408U,bx);
    di+=2;
    bx=ew(h,0xC326U);
    eset(h,bx+0x8190U,di);
    eset(h,0xC326U,bx+2);
    di+=2;
    h->next=di&0xFFFFU;
    return((di-6)&0xFFFFU);
}

/*
 * update - one more use of a leaf (or node): move it up past its equals
 */
static VOID
update(struct hyp *h, UINT di, INT leaf)
{
    UINT bx, si, t;
    INT first=1;
    ULONG steps=0;

    for ( ; ; ) {
        if (++steps > 100000UL) {
            h->bad=1;
            return;
        }
        bx=dw(h,di+0xC408U);
        if (bx >= 0x2000U) {
            return;
        }
        si=ew(h,bx+0xC326U);
        eset(h,bx+0xC326U,si+2);
        if (di != si) {
            bx=dw(h,di+0x9206U);
            if (first && leaf) {
                eset(h,bx+0x818FU,si);
            }
            else {
                dset(h,bx+0x6006U,si);
                dset(h,bx+0x6004U,si);
            }
            t=dw(h,si+0x9206U);
            dset(h,si+0x9206U,bx);
            bx=t;
            if ((bx&1) == 0) {
                dset(h,bx+0x6006U,di);
                dset(h,bx+0x6004U,di);
            }
            else {
                eset(h,bx+0x818FU,di);
            }
            dset(h,di+0x9206U,bx);
        }
        dset(h,si+0xC408U,dw(h,si+0xC408U)+2);
        di=dw(h,si+0x6004U);
        if (si == 0) {
            return;
        }
        first=0;
    }
}

/*
 * inittree - a fresh tree for the next block
 */
static VOID
inittree(struct hyp *h)
{
    UINT si, di, k;

    for (k=0xC328U ; k < 0xE328U ; k++) {
        h->es[k&0xFFFFU]=0;
    }
    di=h->d451b;
    for (si=0, k=0 ; k < 0x1FFFU ; k++, si+=2, di+=2) {
        eset(h,si,di);
        eset(h,di+0x4000U,si);
        eset(h,di+0x8190U,0);
    }
    for (k=0 ; k < 4 ; k++) {
        eset(h,0xC320U+2*k,h->d451b);
    }
    dset(h,0x9206U,1);
    dset(h,0xC408U,2);
    dset(h,0x6004U,0);
    eset(h,0xC326U,2);
    eset(h,0x8190U,0);
    h->next=2;
    for (k=(h->d451b >> 1)-1 ; k > 0 ; k--) {
        update(h,newnode(h),0);
    }
}

/*
 * symbol - read one code from the tree
 */
static UINT
symbol(struct hyp *h)
{
    UINT si=0, ax;
    ULONG steps=0;

    for ( ; ; ) {
        si=dw(h,si+0x9206U);
        if (si&1) {
            break;
        }
        si=(si+2*bit(h))&0xFFFFU;
        if (++steps > 40000UL || h->bad) {
            h->bad=1;
            return(0);
        }
    }
    ax=si-1;
    update(h,ew(h,ax+0x8190U),1);
    return(ax);
}

/*
 * regroup - a token from a group of rarely used ones moves to the next
 */
static VOID
regroup(struct hyp *h, UINT si)
{
    UINT bx, di, t;

    bx=ew(h,si+0x8190U);
    di=ew(h,bx+0xC322U);
    bx=ew(h,si+0x4000U);
    eset(h,bx,di);
    t=ew(h,di+0x4000U);
    eset(h,di+0x4000U,bx);
    bx=t;
    eset(h,bx,si);
    eset(h,si+0x4000U,bx);
    bx=ew(h,di+0x8190U);
    if (bx == 4) {
        update(h,newnode(h),0);
        update(h,(h->next-2)&0xFFFFU,1);
        return;
    }
    bx+=2;
    eset(h,di+0x8190U,bx);
    eset(h,bx+0xC320U,di+2);
}

/*
 * hypmode - sizes that follow from the number of tokens in the block
 */
static VOID
hypmode(struct hyp *h)
{
    UINT ax=(0x9CU*(h->n-0xFFU))/0x1F00U;

    ax=(ax&0xFFFEU)+4;
    h->d450f=0xFFFCU;
    h->d4511=8;
    h->d4513=ax;
    h->d451d=0x546;
    h->d4515=ax+0x1FE;
    h->d4517=(4+h->d4511-h->d450f)&0xFFFFU;
    h->d4519=h->d4517+ax+2;
    h->d451b=h->d4519+6;
}

/*
 * ptr - a pointer token has to point at two cells that are there
 */
#define PTR_OK(v,di) (((v) < 0x200U) || ((((v)&1) == 0) && (v) <= (di) && (v) >= 0x200U))

/*
 * block - read the tokens of the next block
 */
static INT
block(struct hyp *h, UINT start)
{
    UINT di, end, bx, ax, si, v;

    h->n=num(h,0x1FFFU);
    if (h->n < 0xFFU || h->n > 0x1FFFU || h->bad) {
        return(0);
    }
    hypmode(h);
    inittree(h);
    end=h->n*2;
    h->first=start;
    h->prev=0x200;
    eset(h,0xC320U,h->d451b+0x1FE);
    for (di=start ; di < end ; di+=2) {
        if (h->bad) {
            return(0);
        }
        if (di > h->d4515) {
            eset(h,0xC320U,di+h->d451b-h->d4513);
        }
        bx=symbol(h);
        if (bx == 0) {                  /* a run of pointers, 4 apart      */
            ax=h->prev+4;
            if (!PTR_OK(ax&0xFFFFU,di)) {
                return(0);
            }
            dset(h,di,ax);
            do {
                di+=2;
                ax+=4;
                if (di >= end || !PTR_OK(ax&0xFFFFU,di)) {
                    return(0);
                }
                dset(h,di,ax);
            } while (bit(h) != 0 && !h->bad);
            h->prev=ax&0xFFFFU;
            continue;
        }
        if (bx < h->d4517) {            /* near the last pointer           */
            v=(bx-2+h->d450f+h->prev)&0xFFFFU;
            if (!PTR_OK(v,di)) {
                return(0);
            }
            dset(h,di,v);
            h->prev=v;
            continue;
        }
        if (bx < h->d4519) {            /* back from here                  */
            v=(di-(bx-h->d4517))&0xFFFFU;
            if (!PTR_OK(v,di)) {
                return(0);
            }
            dset(h,di,v);
            h->prev=v;
            continue;
        }
        if (bx < h->d451b) {            /* one of the groups               */
            bx-=h->d4519;
            si=ew(h,bx+0xC322U);
            ax=((ew(h,bx+0xC320U)-si)&0xFFFFU) >> 1;
            v=num(h,ax);
            if (v > ax) {
                return(0);
            }
            si=(si+2*v)&0xFFFFU;
            ax=ew(h,si+0x4000U);
            regroup(h,si);
        }
        else {                          /* a token of its own              */
            ax=ew(h,bx+0x4000U);
        }
        if (ax < 0x200U) {
            dset(h,di,ax >> 1);
        }
        else {
            if (!PTR_OK(ax,di)) {
                return(0);
            }
            dset(h,di,ax);
            h->prev=ax;
        }
    }
    return(!h->bad);
}

/*
 * mark - a cell is kept for the next block, and the cells it points at
 */
static VOID
mark(struct hyp *h, UINT di)
{
    UINT t, si, sp=0;

    h->stack[sp++]=di;
    while (sp > 0) {
        t=h->stack[--sp];
        if (dw(h,t-0x5FFEU) != 0) {
            continue;
        }
        dset(h,t-0x5FFEU,1);
        h->cx++;
        si=dw(h,t);
        if (si >= 0x200U) {
            if (sp+2 >= 0x4000U) {
                h->bad=1;
                return;
            }
            h->stack[sp++]=(si-2)&0xFFFFU;
            if (si != t) {
                h->stack[sp++]=si;
            }
        }
    }
}

/*
 * keep - after a full block: the most used cells start the next one
 */
static VOID
keep(struct hyp *h, UINT *start)
{
    UINT di, bx, si, k;

    for (k=0xA002U ; k < 0xA002U+0x3FFEU ; k++) {
        h->ds[k&0xFFFFU]=0;
    }
    h->cx=0;
    di=0x3FFEU;
    do {
        di-=2;
        mark(h,di);
    } while (h->cx < h->d451d && !h->bad && di > 0x1FEU);
    *start=(h->cx+0xFFU)*2;
    bx=0x1FEU;
    di=0x1FCU;
    while (bx < *start && di < 0x4000U) {
        di+=2;
        if (dw(h,di-0x5FFEU) == 0) {
            continue;
        }
        dset(h,di-0x5FFEU,bx);
        si=dw(h,di);
        if (si >= 0x200U) {
            si=dw(h,si-0x5FFEU);
        }
        dset(h,bx,si);
        bx+=2;
    }
}

/*
 * expand - the tokens of the block become bytes
 */
static INT
expand(struct hyp *h)
{
    UINT a, ax, bx, r, sp;

    for (a=h->first ; a < h->n*2 ; a+=2) {
        sp=0;
        h->stack[sp++]=dw(h,a);
        while (sp > 0) {
            ax=h->stack[--sp];
            for ( ; ; ) {
                if (ax < 0x100U) {
                    if ((ULONG)h->z->total >= h->osize) {
                        return(0);
                    }
                    dbsZipPut(h->z,(INT)ax);
                    break;
                }
                if (sp >= 0x4000U || (ax&1) != 0 || ax < 0x200U) {
                    return(0);
                }
                bx=ax;
                r=dw(h,bx);
                if (r == bx) {
                    r=dw(h,bx-2);
                }
                h->stack[sp++]=r;
                ax=dw(h,bx-2);
            }
        }
    }
    return(1);
}

/*
 * The areas come from the Worldgroup allocator and stay for the life of the
 * server.  Memory from the C library's calloc must not be handed to the free
 * the server links to, as that came to grief on V10.
 */
#ifdef DBS_HOST
#define HYPALLOC(n)   calloc(1,(n))
#else
#define HYPALLOC(n)   alczer(n)
#endif
static struct hyp *hypmem;
static UCHAR *hypds, *hypes;

/*
 * hypunpack - the "HP" data of one member
 */
static INT
hypunpack(struct dbszip *z, ULONG osize, ULONG *sum)
{
    struct hyp *h;
    UINT start=0x1FEU;
    INT c, ok=1;

    if (hypmem == NULL) {               /* once; never given back         */
        hypmem=(struct hyp *)HYPALLOC(sizeof(struct hyp));
        hypds=(UCHAR *)HYPALLOC(65536U);
        hypes=(UCHAR *)HYPALLOC(65536U);
    }
    if (hypmem == NULL || hypds == NULL || hypes == NULL) {
        return(0);
    }
    h=hypmem;
    memset(h,0,sizeof(struct hyp));
    h->ds=hypds;
    memset(h->ds,0,65536U);
    h->es=hypes;
    memset(h->es,0,65536U);
    h->z=z;
    h->osize=osize;
    h->sum=0;
    if ((c=hbyte(h)) < 0) {
        ok=0;
        c=0;
    }
    h->bh=(UINT)c;
    h->bl=8;
    h->n=0xFFU;
    while (ok) {
        if (h->n == 0x1FFFU) {          /* the last block was a full one   */
            keep(h,&start);
        }
        else {
            start=0x1FEU;
        }
        if (!block(h,start) || h->bad) {
            ok=0;
            break;
        }
        if (!expand(h)) {
            ok=0;
            break;
        }
        if (h->n == 0xFFU) {            /* the end block                   */
            break;
        }
    }
    while (hbyte(h) >= 0) {             /* the rest is padding             */
    }
    *sum=h->sum;
    return(ok);
}

#endif /* !__MSDOS__ */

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
 * dbsHypNext - unpack the next member of a HYP archive
 */
INT
dbsHypNext(struct dbszip *z,    /* archive state                           */
           const CHAR *dir)     /* folder to unpack into                   */
{
    UCHAR h[22];
    UINT nlen, n;
    ULONG csize, length, chk, sum=0;
    CHAR name[14];
    LONG k;
    INT c, stored, ok=1;

    if (z->left == 0) {
        return(0);
    }
    if (strlen(dir) > 130 || fseek(z->fp,z->dirpos,SEEK_SET) != 0) {
        return(-1);
    }
    n=(UINT)fread(h,1,22,z->fp);
    if (n == 0) {                       /* the end of the archive          */
        z->left=0;
        return(0);
    }
    if (n != 22 || h[0] != 0x1A || h[3] != 0x25
     || !((h[1] == 'H' && h[2] == 'P') || (h[1] == 'S' && h[2] == 'T'))) {
        return(-1);
    }
    stored=(h[1] == 'S');
    csize=get32(h+4);
    length=get32(h+8);
    chk=get32(h+16);
    nlen=h[21];
    if (nlen == 0 || nlen > 12 || csize > DBS_ZMAXOUT || length > DBS_ZMAXOUT
     || (stored && csize != length)) {
        return(-1);
    }
    if (fread(name,1,nlen,z->fp) != nlen) {
        return(-1);
    }
    name[nlen]='\0';
    k=ftell(z->fp);
    z->dirpos=k+(LONG)csize;            /* the next member                 */
    if (!dbsZipFits(z,name,(INT)nlen)) {
        return(-1);
    }
    z->crc16=0;
    z->rle=0;
    if (!dbsZipBegin(z,dir)) {
        return(-1);
    }
    z->inleft=(LONG)csize;
    if (stored) {
        for (k=(LONG)csize ; k > 0 ; k--) {
            if ((c=dbsZipByte(z)) < 0) {
                ok=0;
                break;
            }
            sum=((sum+(ULONG)c)&0xFFFFFFFFUL);
            sum=((sum << 1)|(sum >> 31))&0xFFFFFFFFUL;
            dbsZipPut(z,c);
        }
    }
    else {
#ifdef __MSDOS__
        ok=0;                           /* needs two 64K areas             */
#else
        ok=hypunpack(z,length,&sum);
#endif
    }
    dbsZipEnd(z);
    if (!ok || z->err || (ULONG)z->total != length || sum != chk) {
        remove(z->tmp);
        z->tmp[0]='\0';
        return(-1);
    }
    c=dbsZipDeliver(dir,z->tmp,name);
    z->tmp[0]='\0';
    return(c);
}
