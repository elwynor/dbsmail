/****************************************************************************
 *                                                                          *
 *   DBSMail - FidoNet mailer / tosser for Worldgroup               v2.10e  *
 *                                                                          *
 *   DBS7Z.C - unpacking 7z mail bundles                                    *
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
   7z archives made of LZMA, LZMA2 or stored folders (one coder each, no
   passwords, no filters).  The header may be packed itself.  The window of
   the decoder is as big as the dictionary the archive asks for, but never
   bigger than the data; the 16-bit build takes at most 32K of it.

   The rules of DBSZIP.C apply (temporary file first, CRC checked, nothing
   overwritten, plain 8.3 .PKT names only).  One member is unpacked for each
   call; a folder holding several members (a solid archive) is kept open
   between the calls.
*/

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "DBSZIP.H"

#ifdef __MSDOS__
#define SZ_MAXWIN     32768UL           /* biggest dictionary we hold      */
#define SZ_MAXHDR     8000UL            /* biggest header                  */
#define SZ_MAXFILES   100U
#define SZ_MAXFOLD    32U
#define SZ_MAXLC      3                 /* lc+lp: the literal tables       */
#else
#define SZ_MAXWIN     (96UL*1024UL*1024UL)
#define SZ_MAXHDR     (4UL*1024UL*1024UL)
#define SZ_MAXFILES   4000U
#define SZ_MAXFOLD    1000U
#define SZ_MAXLC      4
#endif

#define M32(x)        ((x)&0xFFFFFFFFUL)

#define SZ_COPY       0
#define SZ_LZMA       1
#define SZ_LZMA2      2

/* probability tables of LZMA, in one array */
#define P_ISMATCH     0
#define P_ISREP       (P_ISMATCH+(12<<4))
#define P_ISREPG0     (P_ISREP+12)
#define P_ISREPG1     (P_ISREPG0+12)
#define P_ISREPG2     (P_ISREPG1+12)
#define P_REP0LONG    (P_ISREPG2+12)
#define P_POSSLOT     (P_REP0LONG+(12<<4))
#define P_SPECIAL     (P_POSSLOT+(4<<6))
#define P_ALIGN       (P_SPECIAL+115)
#define P_LEN         (P_ALIGN+16)
#define P_REPLEN      (P_LEN+514)
#define P_LIT         (P_REPLEN+514)    /* then 0x300<<(lc+lp) of them     */
/* inside a length coder */
#define L_CHOICE      0
#define L_CHOICE2     1
#define L_LOW         2
#define L_MID         (L_LOW+(16<<3))
#define L_HIGH        (L_MID+(16<<3))

struct szfold {
    ULONG pack;                         /* file offset of the packed data  */
    ULONG packsize;
    ULONG unpack;                       /* size of what it holds           */
    INT method;
    UCHAR props[5];
    UINT nprops;
    UINT nsub;                          /* members in it                   */
    ULONG crc;
    INT crcdef;
};

struct szfile {
    CHAR name[14];
    ULONG size, crc;
    INT crcdef;
    INT kind;                           /* 0 data, 1 empty, 2 not a file   */
    UINT fold;
};

struct sz {
    struct szfold *fold;
    struct szfile *file;
    UINT nfold, nfile, next;            /* next: the file to unpack        */
    /* the open folder */
    INT cur;                            /* its number, -1: none            */
    ULONG got;                          /* bytes of it unpacked so far     */
    ULONG ppos;                         /* position for the coding contexts*/
    FILE *fp;
    ULONG ipos, ileft;                  /* packed bytes: where, how many   */
    UCHAR ibuf[512];
    UINT ib, in;
    INT bad;
    UCHAR *win;
    ULONG wsize, wpos, wfill;
    UCHAR *mem;                         /* decode into memory (header)     */
    ULONG memn;
    USHORT *prob;
    ULONG nprob;
    UINT lc, lp, pb;
    UINT state;
    ULONG rep0, rep1, rep2, rep3;
    ULONG range, code;
    ULONG rem;                          /* bytes of a match still to copy  */
    INT started;                        /* range coder initialised         */
    /* LZMA2 */
    INT chunk;                          /* 0 none, 1 stored, 2 LZMA        */
    ULONG cleft, cpack;                 /* output and input left in chunk  */
    INT needprops, needdict;
    INT eof2;
    struct dbszip *z;
};


/*
 * memory: the 16-bit build has no free store of its own, so it takes three
 * blocks from the Worldgroup allocator once and hands them out again
 * (window, probabilities, and a pool for the tables, which is given back
 * as a whole when the archive is closed).
 */
#ifdef __MSDOS__
#define SZ_POOL       32000U
#define SZ_PROBMAX    16384U

static UCHAR *szwin, *szprob, *szpool;
static UINT szused;

static VOID *
szmalloc(UINT n)
{
    VOID *p;

    if (szpool == NULL && (szpool=(UCHAR *)alczer(SZ_POOL)) == NULL) {
        return(NULL);
    }
    n=(n+3U)&~3U;
    if (n > SZ_POOL-szused) {
        return(NULL);
    }
    p=szpool+szused;
    szused+=n;
    return(p);
}

static VOID *
szcalloc(UINT n, UINT size)
{
    VOID *p=szmalloc(n*size);

    if (p != NULL) {
        memset(p,0,n*size);
    }
    return(p);
}

#define szfree(p)     ((VOID)(p))

static VOID *
szbig(INT which, UINT n)
{
    if (which == 0) {
        if (n > 32768U) {
            return(NULL);
        }
        if (szwin == NULL) {
            szwin=(UCHAR *)alczer(32768U);
        }
        return(szwin);
    }
    if (n > SZ_PROBMAX) {
        return(NULL);
    }
    if (szprob == NULL) {
        szprob=(UCHAR *)alczer(SZ_PROBMAX);
    }
    return(szprob);
}

#define szbigfree(p)  ((VOID)(p))
#define szrelease()   (szused=0)
#else
/* calloc from the C library must not meet the server's free (as in DBSHYP) */
static VOID *
szcalloc(size_t n, size_t size)
{
    VOID *p=malloc(n*size);

    if (p != NULL) {
        memset(p,0,n*size);
    }
    return(p);
}
#define szmalloc(n)   malloc(n)
#define szfree(p)     free(p)
#define szbig(w,n)    malloc(n)
#define szbigfree(p)  free(p)
#define szrelease()
#endif

/* ------------------------------------------------------------------ */

static ULONG
get32(const UCHAR *p)
{
    return((ULONG)p[0] | ((ULONG)p[1] << 8) | ((ULONG)p[2] << 16)
          | ((ULONG)p[3] << 24));
}

static INT
inbyte(struct sz *s)                    /* next packed byte, -1 at its end */
{
    UINT n;

    if (s->ileft == 0) {
        return(-1);
    }
    if (s->ib >= s->in) {
        if (fseek(s->fp,(LONG)s->ipos,SEEK_SET) != 0) {
            return(-1);
        }
        n=s->ileft > 512UL ? 512 : (UINT)s->ileft;
        s->in=(UINT)fread(s->ibuf,1,n,s->fp);
        s->ib=0;
        s->ipos+=s->in;
        if (s->in == 0) {
            s->ileft=0;
            return(-1);
        }
    }
    s->ileft--;
    return(s->ibuf[s->ib++]);
}

static VOID
emit(struct sz *s, UINT b)
{
    s->win[(size_t)s->wpos]=(UCHAR)b;
    if (++s->wpos >= s->wsize) {
        s->wpos=0;
    }
    if (s->wfill < s->wsize) {
        s->wfill++;
    }
    s->ppos++;
    if (s->mem != NULL) {
        s->mem[(size_t)s->memn++]=(UCHAR)b;
    }
    else {
        dbsZipPut(s->z,(INT)b);
    }
}

/* ----- LZMA ----- */

static VOID
rcnorm(struct sz *s)
{
    INT c;

    if (s->range < 0x1000000UL) {
        if ((c=inbyte(s)) < 0) {
            s->bad=1;
            c=0;
        }
        s->range=M32(s->range << 8);
        s->code=M32((s->code << 8)|(ULONG)c);
    }
}

static UINT
rcbit(struct sz *s, USHORT *p)
{
    ULONG bound;
    UINT v, r;

    v=*p;
    bound=(s->range >> 11)*v;
    if (s->code < bound) {
        s->range=bound;
        *p=(USHORT)(v+((2048-v) >> 5));
        r=0;
    }
    else {
        s->range-=bound;
        s->code-=bound;
        *p=(USHORT)(v-(v >> 5));
        r=1;
    }
    rcnorm(s);
    return(r);
}

static UINT
rctree(struct sz *s, USHORT *p, INT bits)
{
    UINT m=1;
    INT i;

    for (i=0 ; i < bits ; i++) {
        m=(m << 1)+rcbit(s,p+m);
    }
    return(m-(1U << bits));
}

static UINT
rcrtree(struct sz *s, USHORT *p, INT bits)
{
    UINT m=1, sym=0;
    INT i;

    for (i=0 ; i < bits ; i++) {
        UINT b=rcbit(s,p+m);

        m=(m << 1)+b;
        sym|=b << i;
    }
    return(sym);
}

static ULONG
rcdirect(struct sz *s, INT bits)
{
    ULONG r=0;

    while (bits-- > 0) {
        s->range>>=1;
        s->code=M32(s->code-s->range);
        if (s->code & 0x80000000UL) {   /* went below zero: bit was 0      */
            s->code=M32(s->code+s->range);
            r<<=1;
        }
        else {
            r=(r << 1)|1;
        }
        rcnorm(s);
    }
    return(M32(r));
}

static UINT
rclen(struct sz *s, USHORT *p, UINT posstate)
{
    if (rcbit(s,p+L_CHOICE) == 0) {
        return(rctree(s,p+L_LOW+(posstate << 3),3));
    }
    if (rcbit(s,p+L_CHOICE2) == 0) {
        return(8+rctree(s,p+L_MID+(posstate << 3),3));
    }
    return(16+rctree(s,p+L_HIGH,8));
}

static VOID
lzreset(struct sz *s)                   /* probabilities and state         */
{
    ULONG i;

    for (i=0 ; i < s->nprob ; i++) {
        s->prob[(size_t)i]=1024;
    }
    s->state=0;
    s->rep0=s->rep1=s->rep2=s->rep3=0;
    s->rem=0;
}

static INT
lzsetprops(struct sz *s, UINT d)        /* the lc/lp/pb byte               */
{
    UINT lc=d%9, lp, pb;

    d/=9;
    lp=d%5;
    pb=d/5;
    if (pb > 4 || lc+lp > SZ_MAXLC) {
        return(0);
    }
    s->lc=lc;
    s->lp=lp;
    s->pb=pb;
    s->nprob=P_LIT+(0x300UL << (lc+lp));
    return(1);
}

static INT
rcinit(struct sz *s)
{
    INT c, i;

    s->range=0xFFFFFFFFUL;
    s->code=0;
    if ((c=inbyte(s)) != 0) {
        return(0);
    }
    for (i=0 ; i < 4 ; i++) {
        if ((c=inbyte(s)) < 0) {
            return(0);
        }
        s->code=M32((s->code << 8)|(ULONG)c);
    }
    s->started=1;
    return(s->code != s->range);
}

/*
 * lzdec - up to 'want' more bytes of LZMA data; the bytes made are counted
 * in *done
 */
static INT
lzdec(struct sz *s, ULONG want, ULONG *done)
{
    ULONG made=0, dist, n, src;
    UINT posstate, symbol, len, slot, nb, i, st, pm, lm;
    USHORT *p, *pr=s->prob;
    UINT prev;

    pm=(1U << s->pb)-1;
    lm=(1U << s->lp)-1;
    while (made < want && !s->bad) {
        if (s->rem > 0) {
            n=s->rem;
            if (n > want-made) {
                n=want-made;
            }
            while (n-- > 0) {
                src=s->wpos >= s->rep0+1 ? s->wpos-s->rep0-1
                                        : s->wpos+s->wsize-s->rep0-1;
                emit(s,s->win[(size_t)src]);
                s->rem--;
                made++;
            }
            continue;
        }
        st=s->state;
        posstate=(UINT)(s->ppos&pm);
        if (rcbit(s,pr+P_ISMATCH+(st << 4)+posstate) == 0) {
            prev=s->wfill > 0 ? s->win[(size_t)(s->wpos == 0 ? s->wsize-1 : s->wpos-1)] : 0;
            p=pr+P_LIT+(UINT)(0x300U*((((UINT)s->ppos & lm) << s->lc)
                              +(prev >> (8-s->lc))));
            symbol=1;
            if (st >= 7) {
                UINT mb;

                src=s->wpos >= s->rep0+1 ? s->wpos-s->rep0-1
                                        : s->wpos+s->wsize-s->rep0-1;
                if (s->rep0 >= s->wfill) {
                    s->bad=1;
                    break;
                }
                mb=s->win[(size_t)src];
                do {
                    UINT mbit;

                    mb<<=1;
                    mbit=mb&0x100;
                    i=rcbit(s,p+0x100+mbit+symbol);
                    symbol=(symbol << 1)|i;
                    if (mbit != (i << 8)) {
                        break;
                    }
                } while (symbol < 0x100);
            }
            while (symbol < 0x100) {
                symbol=(symbol << 1)|rcbit(s,p+symbol);
            }
            emit(s,symbol&0xFF);
            made++;
            st=st < 4 ? 0 : (st < 10 ? st-3 : st-6);
            s->state=st;
            continue;
        }
        if (rcbit(s,pr+P_ISREP+st) == 0) {      /* a new match             */
            s->rep3=s->rep2;
            s->rep2=s->rep1;
            s->rep1=s->rep0;
            len=rclen(s,pr+P_LEN,posstate);
            s->state=st < 7 ? 7 : 10;
            nb=len < 4 ? len : 3;
            slot=rctree(s,pr+P_POSSLOT+(nb << 6),6);
            if (slot < 4) {
                s->rep0=slot;
            }
            else {
                UINT direct=(slot >> 1)-1;

                dist=(2UL | (slot&1)) << direct;
                if (slot < 14) {
                    dist+=rcrtree(s,pr+P_SPECIAL+(size_t)(dist-slot),(INT)direct);
                }
                else {
                    dist+=rcdirect(s,(INT)direct-4) << 4;
                    dist+=rcrtree(s,pr+P_ALIGN,4);
                }
                s->rep0=M32(dist);
                if (s->rep0 == 0xFFFFFFFFUL) {  /* the end marker          */
                    s->eof2=1;
                    break;
                }
            }
            len+=2;
        }
        else {
            if (s->wfill == 0) {
                s->bad=1;
                break;
            }
            if (rcbit(s,pr+P_ISREPG0+st) == 0) {
                if (rcbit(s,pr+P_REP0LONG+(st << 4)+posstate) == 0) {
                    s->state=st < 7 ? 9 : 11;       /* a short rep         */
                    if (s->rep0 >= s->wfill) {
                        s->bad=1;
                        break;
                    }
                    src=s->wpos >= s->rep0+1 ? s->wpos-s->rep0-1
                                            : s->wpos+s->wsize-s->rep0-1;
                    emit(s,s->win[(size_t)src]);
                    made++;
                    continue;
                }
            }
            else {
                ULONG d;

                if (rcbit(s,pr+P_ISREPG1+st) == 0) {
                    d=s->rep1;
                }
                else {
                    if (rcbit(s,pr+P_ISREPG2+st) == 0) {
                        d=s->rep2;
                    }
                    else {
                        d=s->rep3;
                        s->rep3=s->rep2;
                    }
                    s->rep2=s->rep1;
                }
                s->rep1=s->rep0;
                s->rep0=d;
            }
            len=rclen(s,pr+P_REPLEN,posstate)+2;
            s->state=st < 7 ? 8 : 11;
        }
        if (s->rep0 >= s->wfill) {      /* reaches back past the start     */
            s->bad=1;
            break;
        }
        s->rem=len;
    }
    *done=made;
    return(!s->bad);
}

/* ----- the open folder: bytes of the decoded data ----- */

static INT
lzma2dec(struct sz *s, ULONG want, ULONG *done)
{
    ULONG made=0, n, k, us, before, d;
    INT c, a, b, e, mode;

    while (made < want && !s->bad) {
        if (s->cleft == 0) {
            if (s->chunk == 2 && (s->cpack != 0 || s->rem != 0)) {
                s->bad=1;               /* the chunk was not used up       */
                break;
            }
            if ((c=inbyte(s)) < 0) {
                s->bad=1;
                break;
            }
            if (c == 0) {
                s->eof2=1;
                break;
            }
            if (c == 1 || c == 2) {     /* stored chunk                    */
                if (c == 1) {
                    s->needdict=0;
                    s->ppos=0;
                    s->wfill=0;
                }
                else if (s->needdict) {
                    s->bad=1;
                    break;
                }
                if ((a=inbyte(s)) < 0 || (b=inbyte(s)) < 0) {
                    s->bad=1;
                    break;
                }
                s->cleft=(((ULONG)a << 8)|(ULONG)b)+1;
                s->chunk=1;
                continue;
            }
            if (c < 0x80) {
                s->bad=1;
                break;
            }
            mode=(c >> 5)&3;
            us=(ULONG)(c&0x1F) << 16;
            if ((a=inbyte(s)) < 0 || (b=inbyte(s)) < 0
             || (c=inbyte(s)) < 0 || (e=inbyte(s)) < 0) {
                s->bad=1;
                break;
            }
            us+=(((ULONG)a << 8)|(ULONG)b)+1;
            s->cpack=(((ULONG)c << 8)|(ULONG)e)+1;
            if (mode == 3) {
                s->needdict=0;
                s->ppos=0;
                s->wfill=0;
            }
            else if (s->needdict) {
                s->bad=1;
                break;
            }
            if (mode >= 2) {
                if ((a=inbyte(s)) < 0 || !lzsetprops(s,(UINT)a)) {
                    s->bad=1;
                    break;
                }
                s->needprops=0;
            }
            else if (s->needprops) {
                s->bad=1;
                break;
            }
            if (mode >= 1) {
                lzreset(s);
            }
            if (s->cpack < 5 || !rcinit(s)) {
                s->bad=1;
                break;
            }
            s->cpack-=5;
            s->cleft=us;
            s->chunk=2;
            continue;
        }
        n=want-made;
        if (n > s->cleft) {
            n=s->cleft;
        }
        if (s->chunk == 1) {
            for (k=0 ; k < n ; k++) {
                if ((c=inbyte(s)) < 0) {
                    s->bad=1;
                    break;
                }
                emit(s,(UINT)c);
            }
            if (s->bad) {
                break;
            }
            s->cleft-=n;
            made+=n;
        }
        else {
            before=s->ileft;
            d=0;
            if (!lzdec(s,n,&d)) {
                break;
            }
            if (before-s->ileft > s->cpack) {
                s->bad=1;
                break;
            }
            s->cpack-=before-s->ileft;
            s->cleft-=d;
            made+=d;
            if (d < n) {
                s->bad=1;               /* ended inside a chunk            */
                break;
            }
        }
    }
    *done=made;
    return(!s->bad);
}

static INT
decode(struct sz *s, ULONG want, ULONG *done)
{
    ULONG made=0;
    INT c;

    *done=0;
    if (s->fold[s->cur].method == SZ_COPY) {
        while (made < want) {
            if ((c=inbyte(s)) < 0) {
                return(0);
            }
            emit(s,(UINT)c);
            made++;
        }
        *done=made;
        return(1);
    }
    if (s->fold[s->cur].method == SZ_LZMA2) {
        return(lzma2dec(s,want,done));
    }
    if (!s->started && !rcinit(s)) {
        return(0);
    }
    return(lzdec(s,want,done));
}

static VOID
closefold(struct sz *s)
{
    szbigfree(s->win);
    szbigfree(s->prob);
    s->win=NULL;
    s->prob=NULL;
    s->cur=-1;
}

/*
 * openfold - get ready to unpack folder n
 */
static INT
openfold(struct sz *s, UINT n, UCHAR *mem)
{
    struct szfold *f=&s->fold[n];
    ULONG dict, w;
    UINT d;

    closefold(s);
    s->mem=mem;
    s->memn=0;
    s->bad=0;
    s->eof2=0;
    s->started=0;
    s->rem=0;
    s->chunk=0;
    s->cleft=s->cpack=0;
    s->needprops=s->needdict=1;
    s->ipos=f->pack;
    s->ileft=f->packsize;
    s->ib=s->in=0;
    s->got=0;
    s->ppos=0;
    s->wpos=s->wfill=0;
    if (f->method == SZ_LZMA) {
        if (f->nprops < 5) {
            return(0);
        }
        dict=get32(f->props+1);
        if (dict < 4096UL) {
            dict=4096UL;
        }
        if (!lzsetprops(s,f->props[0])) {
            return(0);
        }
    }
    else if (f->method == SZ_LZMA2) {
        if (f->nprops < 1 || f->props[0] > 40) {
            return(0);
        }
        d=f->props[0];
        dict=d == 40 ? 0xFFFFFFFFUL : (2UL | (d&1)) << (d/2+11);
        s->lc=s->lp=s->pb=0;
        s->nprob=P_LIT+(0x300UL << SZ_MAXLC);
    }
    else {
        dict=1;
    }
    w=dict < f->unpack ? dict : f->unpack;
    if (w == 0) {
        w=1;
    }
    if (w > SZ_MAXWIN) {
        return(0);
    }
    s->wsize=w;
    s->win=(UCHAR *)szbig(0,(size_t)w);
    if (f->method != SZ_COPY) {
        s->prob=(USHORT *)szbig(1,(size_t)(s->nprob*sizeof(USHORT)));
        if (s->prob == NULL) {
            szbigfree(s->win);
            s->win=NULL;
            return(0);
        }
        if (f->method == SZ_LZMA) {
            lzreset(s);
        }
    }
    if (s->win == NULL) {
        szbigfree(s->prob);
        s->prob=NULL;
        return(0);
    }
    s->cur=(INT)n;
    return(1);
}

/* ----- the header ----- */

struct rd {
    const UCHAR *p;
    ULONG n, pos;
    INT bad;
};

static UINT
r8(struct rd *r)
{
    if (r->pos >= r->n) {
        r->bad=1;
        return(0);
    }
    return(r->p[(size_t)r->pos++]);
}

static ULONG
rnum(struct rd *r)                      /* a 7z number, 32 bits at most    */
{
    UINT first=r8(r), mask=0x80;
    ULONG v=0, b;
    INT i;

    for (i=0 ; i < 8 ; i++) {
        if ((first&mask) == 0) {
            v|=((ULONG)(first&(mask-1))) << (8*i);
            break;
        }
        b=r8(r);
        if (i >= 4 && b != 0) {
            r->bad=1;
        }
        if (i < 4) {
            v|=b << (8*i);
        }
        mask>>=1;
    }
    if (v > 0x7FFFFFFFUL) {
        r->bad=1;
    }
    return(r->bad ? 0 : M32(v));
}

static VOID
rskip(struct rd *r, ULONG n)
{
    if (n > r->n-r->pos) {
        r->bad=1;
        return;
    }
    r->pos+=n;
}

/* a vector of 'n' bits, high bit first; all=1: every bit is set */
static UCHAR *
rbits(struct rd *r, UINT n, INT usedef)
{
    UCHAR *v=(UCHAR *)szmalloc(n+1);
    UINT i, m=0, cur=0;
    INT all=0;

    if (v == NULL) {
        r->bad=1;
        return(NULL);
    }
    if (usedef) {
        all=(INT)r8(r);
    }
    for (i=0 ; i < n ; i++) {
        if (all) {
            v[i]=1;
        }
        else {
            if (m == 0) {
                cur=r8(r);
                m=0x80;
            }
            v[i]=(cur&m) != 0;
            m>>=1;
        }
    }
    return(v);
}

/* digests: the CRCs of 'n' streams */
static INT
rdigests(struct rd *r, UINT n, ULONG *crc, INT *def)
{
    UCHAR *v=rbits(r,n,1);
    UINT i;

    if (v == NULL) {
        return(0);
    }
    for (i=0 ; i < n ; i++) {
        def[i]=v[i];
        if (v[i]) {
            if (r->n-r->pos < 4) {
                r->bad=1;
                break;
            }
            crc[i]=get32(r->p+(size_t)r->pos);
            r->pos+=4;
        }
    }
    szfree(v);
    return(!r->bad);
}

struct tmpsz {                          /* what the stream information says */
    ULONG packpos;
    UINT npack;
    ULONG *packsize;
    UINT nfold;
    struct szfold *fold;
    UINT *nsub;
    ULONG *subsize;
    ULONG *subcrc;
    INT *subdef;
    UINT nsubs;
};

static VOID
freetmp(struct tmpsz *t)
{
    szfree(t->packsize);
    szfree(t->fold);
    szfree(t->nsub);
    szfree(t->subsize);
    szfree(t->subcrc);
    szfree(t->subdef);
    memset(t,0,sizeof(*t));
}

/*
 * rstreams - a StreamsInfo block
 */
static INT
rstreams(struct rd *r, struct tmpsz *t, INT needsub)
{
    UINT id, i, j, k, nc, ncoder;
    ULONG total;
    UCHAR idb[8];
    INT usub=0;
    ULONG *unp=NULL;
    ULONG *fcrc=NULL;
    INT *fdef=NULL;
    INT ok=0;

    memset(t,0,sizeof(*t));
    while (!r->bad) {
        id=(UINT)rnum(r);
        if (id == 0) {
            ok=1;
            break;
        }
        if (id == 6) {                  /* pack info                       */
            t->packpos=rnum(r);
            t->npack=(UINT)rnum(r);
            if (t->npack > SZ_MAXFOLD || r->bad) {
                break;
            }
            t->packsize=(ULONG *)szcalloc(t->npack+1,sizeof(ULONG));
            if (t->packsize == NULL) {
                break;
            }
            for ( ; ; ) {
                id=(UINT)rnum(r);
                if (id == 0 || r->bad) {
                    break;
                }
                if (id == 9) {
                    for (i=0 ; i < t->npack ; i++) {
                        t->packsize[i]=rnum(r);
                    }
                }
                else if (id == 10) {
                    ULONG *c=(ULONG *)szcalloc(t->npack+1,sizeof(ULONG));
                    INT *d=(INT *)szcalloc(t->npack+1,sizeof(INT));

                    if (c == NULL || d == NULL
                     || !rdigests(r,t->npack,c,d)) {
                        szfree(c);
                        szfree(d);
                        r->bad=1;
                        break;
                    }
                    szfree(c);
                    szfree(d);
                }
                else {
                    r->bad=1;
                }
            }
            continue;
        }
        if (id == 7) {                  /* unpack info: the folders        */
            if (rnum(r) != 11) {
                break;
            }
            t->nfold=(UINT)rnum(r);
            if (r8(r) != 0 || t->nfold > SZ_MAXFOLD || r->bad) {
                break;
            }
            t->fold=(struct szfold *)szcalloc(t->nfold+1,sizeof(struct szfold));
            unp=(ULONG *)szcalloc(t->nfold+1,sizeof(ULONG));
            fcrc=(ULONG *)szcalloc(t->nfold+1,sizeof(ULONG));
            fdef=(INT *)szcalloc(t->nfold+1,sizeof(INT));
            if (t->fold == NULL || unp == NULL || fcrc == NULL || fdef == NULL) {
                break;
            }
            for (i=0 ; i < t->nfold && !r->bad ; i++) {
                ncoder=(UINT)rnum(r);
                if (ncoder != 1) {      /* filters and the like            */
                    r->bad=1;
                    break;
                }
                {
                    UINT flags=r8(r), idsize=flags&15;
                    INT method=-1;

                    if (idsize > 8 || (flags&0x10) || (flags&0x80)) {
                        r->bad=1;
                        break;
                    }
                    for (j=0 ; j < idsize ; j++) {
                        idb[j]=(UCHAR)r8(r);
                    }
                    if (idsize == 1 && idb[0] == 0) {
                        method=SZ_COPY;
                    }
                    else if (idsize == 1 && idb[0] == 0x21) {
                        method=SZ_LZMA2;
                    }
                    else if (idsize == 3 && idb[0] == 3 && idb[1] == 1
                          && idb[2] == 1) {
                        method=SZ_LZMA;
                    }
                    if (method < 0) {
                        r->bad=1;
                        break;
                    }
                    t->fold[i].method=method;
                    if (flags&0x20) {
                        UINT pl=(UINT)rnum(r);

                        if (pl > 5 || r->bad) {
                            r->bad=1;
                            break;
                        }
                        for (j=0 ; j < pl ; j++) {
                            t->fold[i].props[j]=(UCHAR)r8(r);
                        }
                        t->fold[i].nprops=pl;
                    }
                }
            }
            if (r->bad) {
                break;
            }
            for ( ; ; ) {
                id=(UINT)rnum(r);
                if (id == 0 || r->bad) {
                    break;
                }
                if (id == 12) {         /* sizes                           */
                    for (i=0 ; i < t->nfold ; i++) {
                        unp[i]=rnum(r);
                    }
                }
                else if (id == 10) {
                    if (!rdigests(r,t->nfold,fcrc,fdef)) {
                        r->bad=1;
                    }
                }
                else {
                    r->bad=1;
                }
            }
            for (i=0 ; i < t->nfold ; i++) {
                t->fold[i].unpack=unp[i];
                t->fold[i].crc=fcrc[i];
                t->fold[i].crcdef=fdef[i];
                t->fold[i].nsub=1;
            }
            continue;
        }
        if (id == 8) {                  /* sub streams                     */
            usub=1;
            t->nsub=(UINT *)szcalloc(t->nfold+1,sizeof(UINT));
            if (t->nsub == NULL) {
                break;
            }
            for (i=0 ; i < t->nfold ; i++) {
                t->nsub[i]=1;
            }
            id=(UINT)rnum(r);
            if (id == 13) {
                for (i=0 ; i < t->nfold ; i++) {
                    t->nsub[i]=(UINT)rnum(r);
                    if (t->nsub[i] > SZ_MAXFILES) {
                        r->bad=1;
                    }
                }
                id=(UINT)rnum(r);
            }
            for (total=0, i=0 ; i < t->nfold ; i++) {
                total+=t->nsub[i];
            }
            if (r->bad || total > SZ_MAXFILES) {
                break;
            }
            t->nsubs=(UINT)total;
            t->subsize=(ULONG *)szcalloc((UINT)total+1,sizeof(ULONG));
            t->subcrc=(ULONG *)szcalloc((UINT)total+1,sizeof(ULONG));
            t->subdef=(INT *)szcalloc((UINT)total+1,sizeof(INT));
            if (t->subsize == NULL || t->subcrc == NULL || t->subdef == NULL) {
                break;
            }
            /* sizes: all but the last of each folder are stored */
            k=0;
            for (i=0 ; i < t->nfold ; i++) {
                ULONG sum=0;

                if (t->nsub[i] == 0) {
                    continue;
                }
                for (j=0 ; j+1 < t->nsub[i] ; j++) {
                    if (id == 9) {
                        t->subsize[k]=rnum(r);
                        sum+=t->subsize[k];
                    }
                    k++;
                }
                if (sum > t->fold[i].unpack) {
                    r->bad=1;
                }
                t->subsize[k++]=t->fold[i].unpack-sum;
            }
            if (id == 9) {
                id=(UINT)rnum(r);
            }
            /* CRCs: known from the folder when it holds a single stream */
            {
                UINT nunk=0;
                ULONG *uc;
                INT *ud;

                for (i=0 ; i < t->nfold ; i++) {
                    if (!(t->nsub[i] == 1 && t->fold[i].crcdef)) {
                        nunk+=t->nsub[i];
                    }
                }
                uc=(ULONG *)szcalloc(nunk+1,sizeof(ULONG));
                ud=(INT *)szcalloc(nunk+1,sizeof(INT));
                if (uc == NULL || ud == NULL) {
                    szfree(uc);
                    szfree(ud);
                    break;
                }
                while (id != 0 && !r->bad) {
                    if (id == 10) {
                        if (!rdigests(r,nunk,uc,ud)) {
                            r->bad=1;
                        }
                    }
                    else {
                        r->bad=1;
                    }
                    id=(UINT)rnum(r);
                }
                for (k=0, nc=0, i=0 ; i < t->nfold ; i++) {
                    if (t->nsub[i] == 1 && t->fold[i].crcdef) {
                        t->subcrc[k]=t->fold[i].crc;
                        t->subdef[k]=1;
                        k++;
                    }
                    else {
                        for (j=0 ; j < t->nsub[i] ; j++) {
                            t->subcrc[k]=uc[nc];
                            t->subdef[k]=ud[nc];
                            k++;
                            nc++;
                        }
                    }
                }
                szfree(uc);
                szfree(ud);
            }
            if (r->bad) {
                break;
            }
            continue;
        }
        r->bad=1;
        break;
    }
    szfree(unp);
    szfree(fcrc);
    szfree(fdef);
    if (!ok || r->bad) {
        return(0);
    }
    if (!usub && t->nfold > 0) {        /* one stream to a folder          */
        t->nsubs=t->nfold;
        t->subsize=(ULONG *)szcalloc(t->nfold+1,sizeof(ULONG));
        t->subcrc=(ULONG *)szcalloc(t->nfold+1,sizeof(ULONG));
        t->subdef=(INT *)szcalloc(t->nfold+1,sizeof(INT));
        t->nsub=(UINT *)szcalloc(t->nfold+1,sizeof(UINT));
        if (t->subsize == NULL || t->subcrc == NULL || t->subdef == NULL
         || t->nsub == NULL) {
            return(0);
        }
        for (i=0 ; i < t->nfold ; i++) {
            t->nsub[i]=1;
            t->subsize[i]=t->fold[i].unpack;
            t->subcrc[i]=t->fold[i].crc;
            t->subdef[i]=t->fold[i].crcdef;
        }
    }
    (void)needsub;
    return(1);
}

static VOID
freesz(struct sz *s)
{
    if (s != NULL) {
        closefold(s);
        szfree(s->fold);
        szfree(s->file);
        szfree(s);
    }
}

/*
 * packedhdr - the header was packed: unpack it
 */
static UCHAR *
packedhdr(struct dbszip *z, struct rd *r, ULONG *len)
{
    struct tmpsz t;
    struct sz *s;
    UCHAR *mem;
    ULONG done;

    memset(&t,0,sizeof(t));
    if (!rstreams(r,&t,0) || t.nfold < 1 || t.npack < 1) {
        freetmp(&t);
        return(NULL);
    }
    s=(struct sz *)szcalloc(1,sizeof(struct sz));
    if (s == NULL || t.fold[0].unpack == 0 || t.fold[0].unpack > SZ_MAXHDR) {
        szfree(s);
        freetmp(&t);
        return(NULL);
    }
    s->fold=t.fold;
    s->nfold=t.nfold;
    s->fp=z->fp;
    s->z=z;
    s->cur=-1;
    t.fold[0].pack=32UL+t.packpos;
    t.fold[0].packsize=t.packsize[0];
    mem=(UCHAR *)szmalloc((size_t)t.fold[0].unpack+1);
    if (mem == NULL || !openfold(s,0,mem)) {
        szfree(mem);
        closefold(s);
        szfree(s);
        freetmp(&t);
        return(NULL);
    }
    if (!decode(s,t.fold[0].unpack,&done) || done != t.fold[0].unpack
     || (t.fold[0].crcdef
      && (dbsZipCrc32(0xFFFFFFFFUL,mem,(UINT)done)^0xFFFFFFFFUL) != t.fold[0].crc)) {
        szfree(mem);
        closefold(s);
        szfree(s);
        freetmp(&t);
        return(NULL);
    }
    *len=done;
    closefold(s);
    szfree(s);
    freetmp(&t);
    return(mem);
}

/*
 * namefrom - a name of the archive as an 8.3 file name; 0 if it is not one
 */
static INT
namefrom(const UCHAR *p, ULONG avail, CHAR *out, ULONG *used)
{
    UINT n=0, c;
    ULONG i=0;

    while (i+1 < avail) {
        c=p[(size_t)i]|((UINT)p[(size_t)i+1] << 8);
        i+=2;
        if (c == 0) {
            out[n]='\0';
            *used=i;
            return(1);
        }
        if (c >= 0x80 || n >= 12) {
            return(0);                  /* wide characters, or too long    */
        }
        out[n++]=(CHAR)c;
    }
    return(0);
}

static INT
rfiles(struct rd *r, struct sz *s, struct tmpsz *t)
{
    UINT nfile, i, k, f, j, nempty=0;
    UCHAR *empty=NULL, *empfil=NULL, *anti=NULL;
    ULONG used, avail, size, type, pos;
    INT ok=0, gotnam=0;

    nfile=(UINT)rnum(r);
    if (nfile > SZ_MAXFILES || r->bad) {
        return(0);
    }
    s->file=(struct szfile *)szcalloc(nfile+1,sizeof(struct szfile));
    if (s->file == NULL) {
        return(0);
    }
    s->nfile=nfile;
    for ( ; ; ) {
        type=rnum(r);
        if (type == 0 || r->bad) {
            break;
        }
        size=rnum(r);
        if (size > r->n-r->pos) {
            r->bad=1;
            break;
        }
        pos=r->pos;
        if (type == 14) {
            empty=rbits(r,nfile,0);
            for (nempty=0, i=0 ; empty != NULL && i < nfile ; i++) {
                nempty+=empty[i];
            }
        }
        else if (type == 15 && empty != NULL) {
            empfil=rbits(r,nempty,0);
        }
        else if (type == 16 && empty != NULL) {
            anti=rbits(r,nempty,0);
        }
        else if (type == 17) {
            if (r8(r) != 0) {
                r->bad=1;
                break;
            }
            avail=size-1;
            for (i=0 ; i < nfile ; i++) {
                if (!namefrom(r->p+(size_t)r->pos,avail,s->file[i].name,&used)) {
                    s->file[i].kind=3;  /* a name we cannot use            */
                    s->file[i].name[0]='\0';
                    /* skip to the end of this name */
                    used=0;
                    while (used+1 < avail
                        && (r->p[(size_t)(r->pos+used)] | r->p[(size_t)(r->pos+used+1)]) != 0) {
                        used+=2;
                    }
                    used+=2;
                    if (used > avail) {
                        r->bad=1;
                        break;
                    }
                }
                r->pos+=used;
                avail-=used;
            }
            gotnam=1;
        }
        r->pos=pos+size;
        if (r->bad) {
            break;
        }
    }
    if (r->bad || !gotnam) {
        goto done;
    }
    /* which file has which stream */
    f=0;
    j=0;
    k=0;                                /* the number among the empty ones */
    for (i=0 ; i < nfile ; i++) {
        struct szfile *p=&s->file[i];

        if (empty != NULL && empty[i]) {
            if (anti != NULL && anti[k]) {
                p->kind=2;
            }
            else if (empfil != NULL && empfil[k]) {
                if (p->kind != 3) {
                    p->kind=1;
                }
            }
            else {
                p->kind=2;              /* a folder                        */
            }
            k++;
            continue;
        }
        while (f < t->nfold && j >= t->nsub[f]) {
            f++;
            j=0;
        }
        if (f >= t->nfold) {
            goto done;
        }
        {
            UINT idx=0, g;

            for (g=0 ; g < f ; g++) {
                idx+=t->nsub[g];
            }
            idx+=j;
            if (p->kind != 3) {
                p->kind=0;
            }
            p->fold=f;
            p->size=t->subsize[idx];
            p->crc=t->subcrc[idx];
            p->crcdef=t->subdef[idx];
        }
        j++;
    }
    ok=1;
done:
    szfree(empty);
    szfree(empfil);
    szfree(anti);
    return(ok);
}

/*
 * parse - read the archive's tables
 */
static struct sz *
parse(struct dbszip *z)
{
    UCHAR sh[32];
    struct sz *s;
    struct tmpsz t;
    struct rd r;
    UCHAR *hdr, *fresh;
    ULONG off, size, len, k;
    UINT id, i, loops;
    INT ok=0;

    szrelease();
    memset(&t,0,sizeof(t));
    if (fseek(z->fp,0L,SEEK_SET) != 0 || fread(sh,1,32,z->fp) != 32
     || sh[6] != 0 || (dbsZipCrc32(0xFFFFFFFFUL,sh+12,20)^0xFFFFFFFFUL) != get32(sh+8)) {
        return(NULL);
    }
    if (get32(sh+16) != 0 || get32(sh+24) != 0) {
        return(NULL);
    }
    off=get32(sh+12);
    size=get32(sh+20);
    s=(struct sz *)szcalloc(1,sizeof(struct sz));
    if (s == NULL) {
        return(NULL);
    }
    s->cur=-1;
    s->fp=z->fp;
    s->z=z;
    if (size == 0) {                    /* an empty archive                */
        return(s);
    }
    if (size > SZ_MAXHDR || off > 0x7FFFFFFFUL-32UL-size
     || fseek(z->fp,(LONG)(32UL+off),SEEK_SET) != 0) {
        szfree(s);
        return(NULL);
    }
    hdr=(UCHAR *)szmalloc((size_t)size);
    if (hdr == NULL || fread(hdr,1,(size_t)size,z->fp) != (size_t)size
     || (dbsZipCrc32(0xFFFFFFFFUL,hdr,(UINT)size)^0xFFFFFFFFUL) != get32(sh+28)) {
        szfree(hdr);
        szfree(s);
        return(NULL);
    }
    len=size;
    for (loops=0 ; loops < 4 ; loops++) {
        r.p=hdr;
        r.n=len;
        r.pos=0;
        r.bad=0;
        id=(UINT)rnum(&r);
        if (id == 0x17) {               /* a packed header                 */
            fresh=packedhdr(z,&r,&k);
            szfree(hdr);
            hdr=fresh;
            len=k;
            if (hdr == NULL) {
                szfree(s);
                return(NULL);
            }
            continue;
        }
        break;
    }
    if (id != 1 || loops >= 4) {
        goto done;
    }
    /* the header proper */
    id=(UINT)rnum(&r);
    if (id == 2) {                      /* archive properties: skipped     */
        for ( ; ; ) {
            id=(UINT)rnum(&r);
            if (id == 0 || r.bad) {
                break;
            }
            rskip(&r,rnum(&r));
        }
        id=(UINT)rnum(&r);
    }
    if (id == 3) {                      /* more streams: not used          */
        goto done;
    }
    if (id == 4) {
        if (!rstreams(&r,&t,1)) {
            goto done;
        }
        id=(UINT)rnum(&r);
    }
    if (id == 5) {
        if (!rfiles(&r,s,&t)) {
            goto done;
        }
        id=(UINT)rnum(&r);
    }
    if (id != 0 || r.bad) {
        goto done;
    }
    /* where the packed data of each folder lies */
    s->nfold=t.nfold;
    if (t.nfold > 0) {
        ULONG pos=32UL+t.packpos;

        if (t.npack < t.nfold) {
            goto done;
        }
        s->fold=t.fold;
        t.fold=NULL;
        for (i=0 ; i < t.nfold ; i++) {
            s->fold[i].pack=pos;
            s->fold[i].packsize=t.packsize[i];
            s->fold[i].nsub=t.nsub[i];
            if (t.packsize[i] > 0x7FFFFFFFUL-pos) {
                goto done;
            }
            pos+=t.packsize[i];
        }
    }
    ok=1;
done:
    szfree(hdr);
    freetmp(&t);
    if (!ok) {
        freesz(s);
        return(NULL);
    }
    return(s);
}

VOID
dbs7zFree(struct dbszip *z)
{
    if (z->ext != NULL) {
        freesz((struct sz *)z->ext);
        z->ext=NULL;
    }
    szrelease();
}

/*
 * dbs7zNext - unpack the next member of a 7z archive
 */
INT
dbs7zNext(struct dbszip *z,     /* archive state                           */
          const CHAR *dir)      /* folder to unpack into                   */
{
    struct sz *s;
    struct szfile *f;
    ULONG done, want;
    INT rc;

    if (z->left == 0) {
        return(0);
    }
    if (strlen(dir) > 130) {
        return(-1);
    }
    if (z->ext == NULL) {
        if ((z->ext=parse(z)) == NULL) {
            return(-1);
        }
    }
    s=(struct sz *)z->ext;
    for ( ; ; ) {
        if (s->next >= s->nfile) {
            z->left=0;
            return(0);
        }
        f=&s->file[s->next++];
        if (f->kind != 2) {
            break;
        }
    }
    if (f->kind == 3 || !dbsZipFits(z,f->name,(INT)strlen(f->name))
     || f->size > DBS_ZMAXOUT || (f->kind == 0 && !f->crcdef)) {
        return(-1);
    }
    z->crc16=0;
    z->rle=0;
    if (!dbsZipBegin(z,dir)) {
        return(-1);
    }
    s->z=z;
    s->mem=NULL;
    rc=1;
    if (f->kind == 0) {
        if (s->cur != (INT)f->fold) {
            if (s->cur >= 0 || !openfold(s,f->fold,NULL)) {
                rc=0;
            }
        }
        if (rc) {
            want=f->size;
            rc=decode(s,want,&done) && done == want;
            s->got+=done;
            if (rc && s->got >= s->fold[s->cur].unpack) {
                closefold(s);           /* that was the last of the folder */
            }
        }
    }
    dbsZipEnd(z);
    if (!rc || z->err || (ULONG)z->total != f->size
     || (f->kind == 0 && (z->crc^0xFFFFFFFFUL) != f->crc)) {
        remove(z->tmp);
        z->tmp[0]='\0';
        return(-1);
    }
    rc=dbsZipDeliver(dir,z->tmp,f->name);
    z->tmp[0]='\0';
    return(rc);
}
