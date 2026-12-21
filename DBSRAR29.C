/*****************************************************************************
 *                                                                          *
 *   DBSMail - FidoNet mailer / tosser for Worldgroup               v2.10d  *
 *                                                                          *
 *   DBSRAR29.C - RAR 3.x and 4.x (unpack version 29) decoder               *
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
   The packed data of a RAR 3.x/4.x member is a mix of two kinds of block:

     LZ    a 4 MB sliding window, four Huffman tables (299 main symbols,
           60 distance slots, 17 low distance bits, 28 length slots) sent
           as deltas against the previous ones;
     PPM   PPMd variant H with RAR's own range coder, and an escape byte
           for the codes that are not plain bytes.

   Either kind can carry "filters": small programs for the RAR virtual
   machine that undo a transform (x86 calls, deltas, pictures, audio) on a
   block of the output.  Only the six standard programs that RAR itself
   writes are known here, by their length and CRC32; they are run as C
   code.  Any other program makes the member undecodable.

   The window holds the unfiltered data (later matches refer to it); the
   filtered data goes straight to the caller's buffer.  The window grows
   to what the member needs, never past maxwin or 4 MB.

   The PPMd model further down is adapted from the public domain Ppmd7.c
   (PPMd var.H, 2010-03-12) by Igor Pavlov, based on PPMd var.H (2001) by
   Dmitry Shkarin, public domain.  It keeps the same algorithm and order
   of operations but works on offsets with byte access, so that no
   structure is laid over the model memory.
*/

#include <stdlib.h>
#include <string.h>
#include "DBSRAR.H"

#define R29_MAXWIN    0x400000UL        /* largest dictionary of RAR 3.x   */
#define R29_MINWIN    0x10000UL         /* smallest window we make         */
#define R29_ROOM      0x200UL           /* room kept free in the window    */
#define R29_PPMMAX    64U               /* PPMd model: most MB we give     */

#define R29_NC        299               /* main symbols                    */
#define R29_DC        60                /* distance slots                  */
#define R29_LDC       17                /* low distance symbols            */
#define R29_RC        28                /* length slots                    */
#define R29_BC        20                /* bit length symbols              */
#define R29_TABS      (R29_NC+R29_DC+R29_LDC+R29_RC)
#define R29_QB        10                /* bits of the quick lookup        */

#define R29_VMSIZE    0x40000UL         /* filter memory                   */
#define R29_MAXPROG   1024U             /* filter programs kept            */
#define R29_MAXFLT    8192U             /* filters waiting for their data  */

#define F_E8          1                 /* the standard filters            */
#define F_E8E9        2
#define F_ITANIUM     3
#define F_DELTA       4
#define F_RGB         5
#define F_AUDIO       6

/* PPMd */
#define PPM_UNIT      12                /* bytes of a model unit           */
#define PPM_NIDX      38                /* sizes of free lists             */
#define PPM_MAXFREQ   124
#define PPM_INTBITS   7
#define PPM_PERBITS   7
#define PPM_BINSCALE  (1U << (PPM_INTBITS+PPM_PERBITS))
#define PPM_MAXORDER  64
#define PPM_TOP       0x1000000U
#define PPM_BOT       0x8000U
#define PPM_SN        6                 /* bytes of a state                */

struct r29in {                          /* bit input (MSB first)           */
    const UCHAR *p;
    ULONG n;                            /* bytes there are                 */
    ULONG ip;                           /* byte we are in                  */
    UINT ib;                            /* bits of it used                 */
};

struct r29huf {                         /* canonical Huffman decoder       */
    USHORT quick[1 << R29_QB];          /* length << 12 | symbol, 0: long  */
    UINT first[16];                     /* first code, left-justified      */
    UINT limit[16];                     /* first code past this length     */
    USHORT pos[16];                     /* where the length starts in sym  */
    USHORT sym[R29_NC];
};

struct r29see {
    USHORT summ;
    UCHAR shift, count;
};

struct r29ppm {                         /* PPMd variant H                  */
    UCHAR *base;                        /* model memory                    */
    UINT size;                          /* bytes of it in use              */
    UINT align;                         /* offset of the text area         */
    UINT minctx, maxctx, found;         /* offsets into base               */
    UINT orderfall, initesc, prevsucc, maxorder, hibits;
    INT runlen, initrl;
    UINT glue;
    UINT lounit, hiunit, text, ustart;
    UINT freel[PPM_NIDX];
    UCHAR i2u[PPM_NIDX], u2i[128];
    UCHAR ns2i[256], ns2bs[256], hb2f[256];
    struct r29see dummy, see[25][16];
    USHORT binsumm[128][64];
    UINT low, code, range;              /* range decoder                   */
    INT bad;
    struct r29in *bi;
};

struct r29prog {                        /* a filter program seen           */
    INT type;
    ULONG oldlen;                       /* block length it had last time   */
};

struct r29flt {                         /* a filter waiting for its block  */
    INT type;
    ULONG start, len;                   /* in bytes of the member          */
    UINT r[7];
};

struct r29 {
    ULONG wcap;                         /* biggest window allowed          */
    UCHAR *win;
    ULONG wsize, wmask;
    ULONG wptr;                         /* next byte to write              */
    ULONG wfill;                        /* bytes of history in it          */
    INT begun;                          /* a member was run                */
    INT ok;                             /* and it went well                */
    struct r29in bi;
    UCHAR *out;
    ULONG outlen;
    ULONG opos;                         /* bytes of the member decoded     */
    ULONG odone;                        /* and written to out              */
    ULONG obase;                        /* window index of its first byte  */
    /* LZ */
    UCHAR oldtab[R29_TABS];
    struct r29huf hmain, hdist, hlow, hlen;
    UINT olddist[4];
    UINT lastlen;
    UINT lowdist, lowrep;
    INT tabread;                        /* tables there for the next member*/
    INT ppmblock;                       /* current block is PPM            */
    /* PPM */
    struct r29ppm pm;
    INT ppmok;                          /* model ready                     */
    INT esc;                            /* escape byte                     */
    /* filters */
    struct r29prog *prog;
    UINT nprog, lastprog;
    struct r29flt *flt;
    UINT nflt, maxflt;
    UCHAR *vm;                          /* filter memory                   */
    UCHAR *code;                        /* a filter definition             */
};

static const UCHAR lbits[R29_RC]={
    0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5
};
static const UCHAR dbits[R29_DC]={
    0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,
    13,13,14,14,15,15,16,16,16,16,16,16,16,16,16,16,16,16,16,16,
    18,18,18,18,18,18,18,18,18,18,18,18
};
static const UCHAR sdbase[8]={0,4,8,16,32,64,128,192};
static const UCHAR sdbits[8]={2,2,3,4,5,6,6,6};
static UINT lbase[R29_RC];
static UINT dbase[R29_DC];
static INT basesdone;

static const USHORT ppminitbin[8]={
    0x3CDD,0x1F3F,0x59BF,0x48F3,0x64A1,0x5ABC,0x6632,0x6051
};
static const UCHAR ppmexpesc[16]={
    25,14,9,7,5,5,4,4,4,3,3,3,2,2,2,2
};

/* ---------------------------------------------------------------------- */
/*  little helpers                                                        */
/* ---------------------------------------------------------------------- */

static UINT
g16(const UCHAR *p)                     /* little-endian 16 bits           */
{
    return((UINT)p[0] | ((UINT)p[1] << 8));
}

static UINT
g32(const UCHAR *p)                     /* little-endian 32 bits           */
{
    return((UINT)p[0] | ((UINT)p[1] << 8) | ((UINT)p[2] << 16)
          | ((UINT)p[3] << 24));
}

static VOID
p16(UCHAR *p, UINT v)
{
    p[0]=(UCHAR)v;
    p[1]=(UCHAR)(v >> 8);
}

static VOID
p32(UCHAR *p, UINT v)
{
    p[0]=(UCHAR)v;
    p[1]=(UCHAR)(v >> 8);
    p[2]=(UCHAR)(v >> 16);
    p[3]=(UCHAR)(v >> 24);
}

/* crcbyte - one byte into a CRC32 (of a filter program, to know it) */
static UINT
crcbyte(UINT c, UINT b)
{
    INT k;

    c^=b & 0xFF;
    for (k=0 ; k < 8 ; k++) {
        c=(c >> 1) ^ (0xEDB88320U & (0U-(c & 1U)));
    }
    return(c);
}

/* ---------------------------------------------------------------------- */
/*  bit input                                                             */
/* ---------------------------------------------------------------------- */

/* bpeek - the next 16 bits (zeros past the end), not used up */
static UINT
bpeek(const struct r29in *b)
{
    ULONG a=b->ip;
    UINT v;

    if (a+2 < b->n) {
        v=((UINT)b->p[a] << 16) | ((UINT)b->p[a+1] << 8) | b->p[a+2];
    }
    else {
        v=0;
        if (a < b->n) {
            v|=(UINT)b->p[a] << 16;
        }
        if (a+1 < b->n) {
            v|=(UINT)b->p[a+1] << 8;
        }
    }
    return((v >> (8-b->ib)) & 0xFFFFU);
}

static VOID
badd(struct r29in *b, UINT n)           /* use up n bits                   */
{
    b->ib+=n;
    b->ip+=b->ib >> 3;
    b->ib&=7;
}

static UINT
bget(struct r29in *b, UINT n)           /* read n (1..16) bits             */
{
    UINT v=bpeek(b) >> (16-n);

    badd(b,n);
    return(v);
}

static INT
bover(const struct r29in *b)            /* more used than there was?       */
{
    return(b->ip > b->n || (b->ip == b->n && b->ib != 0));
}

/* rdnum - a number in the coding of the filter definitions */
static UINT
rdnum(struct r29in *b)
{
    UINT v=bpeek(b);

    switch (v & 0xC000U) {
    case 0:
        badd(b,6);
        return((v >> 10) & 0xF);
    case 0x4000:
        if ((v & 0x3C00U) == 0) {
            v=0xFFFFFF00U | ((v >> 2) & 0xFF);
            badd(b,14);
        }
        else {
            v=(v >> 6) & 0xFF;
            badd(b,10);
        }
        return(v);
    case 0x8000:
        badd(b,2);
        v=bpeek(b);
        badd(b,16);
        return(v);
    default:
        badd(b,2);
        v=bpeek(b) << 16;
        badd(b,16);
        v|=bpeek(b);
        badd(b,16);
        return(v);
    }
}

/* ---------------------------------------------------------------------- */
/*  Huffman tables                                                        */
/* ---------------------------------------------------------------------- */

/* hufmake - decoder for n code lengths (0..15); 0 if they do not fit */
static INT
hufmake(struct r29huf *h, const UCHAR *len, UINT n)
{
    UINT cnt[16], next[16];
    UINT i, l, code, idx, c, k, e;

    memset(cnt,0,sizeof(cnt));
    for (i=0 ; i < n ; i++) {
        cnt[len[i] & 15]++;
    }
    cnt[0]=0;
    code=0;
    idx=0;
    h->first[0]=h->limit[0]=0;
    h->pos[0]=0;
    for (l=1 ; l < 16 ; l++) {
        h->first[l]=code << (16-l);
        h->pos[l]=(USHORT)idx;
        next[l]=idx;
        idx+=cnt[l];
        code+=cnt[l];
        if (code > (1U << l)) {         /* over-subscribed                 */
            return(0);
        }
        h->limit[l]=code << (16-l);
        code<<=1;
    }
    for (i=0 ; i < n ; i++) {
        if ((l=len[i] & 15) != 0) {
            h->sym[next[l]++]=(USHORT)i;
        }
    }
    memset(h->quick,0,sizeof(h->quick));
    for (l=1 ; l <= R29_QB ; l++) {
        for (k=0 ; k < cnt[l] ; k++) {
            c=((h->first[l] >> (16-l))+k) << (R29_QB-l);
            e=(l << 12) | h->sym[h->pos[l]+k];
            for (i=0 ; i < (1U << (R29_QB-l)) ; i++) {
                h->quick[c+i]=(USHORT)e;
            }
        }
    }
    return(1);
}

/* hufget - next symbol, or -1 for a code that is not in the table */
static INT
hufget(struct r29in *b, const struct r29huf *h)
{
    UINT v=bpeek(b), e, l;

    e=h->quick[v >> (16-R29_QB)];
    if (e != 0) {
        badd(b,e >> 12);
        return((INT)(e & 0xFFF));
    }
    for (l=R29_QB+1 ; l < 16 ; l++) {
        if (v < h->limit[l]) {
            badd(b,l);
            return((INT)h->sym[h->pos[l]+((v-h->first[l]) >> (16-l))]);
        }
    }
    return(-1);
}

/* ---------------------------------------------------------------------- */
/*  PPMd variant H (adapted from the public domain Ppmd7.c, see above)    */
/* ---------------------------------------------------------------------- */

#define PB(o)         (pm->base+(o))
#define CNS(c)        g16(PB(c))        /* context: number of states       */
#define CSF(c)        g16(PB(c)+2)      /*          sum of frequencies     */
#define CST(c)        g32(PB(c)+4)      /*          its states             */
#define CSX(c)        g32(PB(c)+8)      /*          suffix context         */
#define SETNS(c,v)    p16(PB(c),(v))
#define SETSF(c,v)    p16(PB(c)+2,(v))
#define SETST(c,v)    p32(PB(c)+4,(v))
#define SETSX(c,v)    p32(PB(c)+8,(v))
#define ONE(c)        ((c)+2)           /* the one state of a binary ctx   */
#define SSYM(s)       (PB(s)[0])        /* state: symbol                   */
#define SFRQ(s)       (PB(s)[1])        /*        frequency                */
#define SSUC(s)       g32(PB(s)+2)      /*        successor                */
#define SETSUC(s,v)   p32(PB(s)+2,(v))
#define U2B(n)        ((UINT)(n)*PPM_UNIT)
#define U2I(n)        (pm->u2i[(n)-1])
#define I2U(i)        (pm->i2u[i])

/* ppmtables - the fixed tables of the model */
static VOID
ppmtables(struct r29ppm *pm)
{
    UINT i, k, m, step;

    for (i=0, k=0 ; i < PPM_NIDX ; i++) {
        step=(i >= 12 ? 4 : (i >> 2)+1);
        do {
            pm->u2i[k++]=(UCHAR)i;
        } while (--step);
        pm->i2u[i]=(UCHAR)k;
    }
    pm->ns2bs[0]=0;
    pm->ns2bs[1]=2;
    memset(pm->ns2bs+2,4,9);
    memset(pm->ns2bs+11,6,256-11);
    for (i=0 ; i < 3 ; i++) {
        pm->ns2i[i]=(UCHAR)i;
    }
    for (m=i, k=1 ; i < 256 ; i++) {
        pm->ns2i[i]=(UCHAR)m;
        if (--k == 0) {
            k=(++m)-2;
        }
    }
    memset(pm->hb2f,0,0x40);
    memset(pm->hb2f+0x40,8,0x100-0x40);
}

static VOID
ppmins(struct r29ppm *pm, UINT node, UINT indx)
{
    p32(PB(node),pm->freel[indx]);
    pm->freel[indx]=node;
}

static UINT
ppmrem(struct r29ppm *pm, UINT indx)
{
    UINT node=pm->freel[indx];

    pm->freel[indx]=g32(PB(node));
    return(node);
}

static VOID
ppmsplit(struct r29ppm *pm, UINT ptr, UINT oldi, UINT newi)
{
    UINT i, k, nu=I2U(oldi)-I2U(newi);

    ptr+=U2B(I2U(newi));
    if (I2U(i=U2I(nu)) != nu) {
        k=I2U(--i);
        ppmins(pm,ptr+U2B(k),nu-k-1);
    }
    ppmins(pm,ptr,i);
}

/* ppmglue - join neighbouring free blocks (nodes: stamp, nu, next, prev) */
static VOID
ppmglue(struct r29ppm *pm)
{
    UINT head=pm->align+pm->size;
    UINT n=head, i, nu, nx, node, node2, k;

    pm->glue=255;
    for (i=0 ; i < PPM_NIDX ; i++) {
        nu=I2U(i);
        nx=pm->freel[i];
        pm->freel[i]=0;
        while (nx != 0) {
            node=nx;
            p32(PB(node)+4,n);
            p32(PB(n)+8,nx);
            n=nx;
            nx=g32(PB(node));
            p16(PB(node),0);
            p16(PB(node)+2,nu);
        }
    }
    p16(PB(head),1);
    p32(PB(head)+4,n);
    p32(PB(n)+8,head);
    if (pm->lounit != pm->hiunit) {
        p16(PB(pm->lounit),1);
    }
    while (n != head) {
        node=n;
        nu=g16(PB(node)+2);
        for (;;) {
            node2=node+nu*PPM_UNIT;
            nu+=g16(PB(node2)+2);
            if (g16(PB(node2)) != 0 || nu >= 0x10000U) {
                break;
            }
            p32(PB(g32(PB(node2)+8))+4,g32(PB(node2)+4));
            p32(PB(g32(PB(node2)+4))+8,g32(PB(node2)+8));
            p16(PB(node)+2,nu);
        }
        n=g32(PB(node)+4);
    }
    for (n=g32(PB(head)+4) ; n != head ; ) {
        node=n;
        nx=g32(PB(node)+4);
        for (nu=g16(PB(node)+2) ; nu > 128 ; nu-=128, node+=128*PPM_UNIT) {
            ppmins(pm,node,PPM_NIDX-1);
        }
        if (I2U(i=U2I(nu)) != nu) {
            k=I2U(--i);
            ppmins(pm,node+k*PPM_UNIT,nu-k-1);
        }
        ppmins(pm,node,i);
        n=nx;
    }
}

static UINT
ppmallocrare(struct r29ppm *pm, UINT indx)
{
    UINT i, n, r;

    if (pm->glue == 0) {
        ppmglue(pm);
        if (pm->freel[indx] != 0) {
            return(ppmrem(pm,indx));
        }
    }
    i=indx;
    do {
        if (++i == PPM_NIDX) {
            n=U2B(I2U(indx));
            pm->glue--;
            return((pm->ustart-pm->text > n) ? (pm->ustart-=n) : 0);
        }
    } while (pm->freel[i] == 0);
    r=ppmrem(pm,i);
    ppmsplit(pm,r,i,indx);
    return(r);
}

static UINT
ppmalloc(struct r29ppm *pm, UINT indx)
{
    UINT n, r;

    if (pm->freel[indx] != 0) {
        return(ppmrem(pm,indx));
    }
    n=U2B(I2U(indx));
    if (n <= pm->hiunit-pm->lounit) {
        r=pm->lounit;
        pm->lounit+=n;
        return(r);
    }
    return(ppmallocrare(pm,indx));
}

static UINT
ppmshrink(struct r29ppm *pm, UINT old, UINT oldnu, UINT newnu)
{
    UINT i0=U2I(oldnu), i1=U2I(newnu), p;

    if (i0 == i1) {
        return(old);
    }
    if (pm->freel[i1] != 0) {
        p=ppmrem(pm,i1);
        memmove(PB(p),PB(old),U2B(newnu));
        ppmins(pm,old,i0);
        return(p);
    }
    ppmsplit(pm,old,i0,i1);
    return(old);
}

static VOID
ppmswap(struct r29ppm *pm, UINT a, UINT b)
{
    UCHAR t[PPM_SN];

    memcpy(t,PB(a),PPM_SN);
    memcpy(PB(a),PB(b),PPM_SN);
    memcpy(PB(b),t,PPM_SN);
}

/* ppmrestart - empty model: order 0 with all 256 symbols */
static VOID
ppmrestart(struct r29ppm *pm)
{
    UINT i, k, m, s;
    USHORT v;

    memset(pm->freel,0,sizeof(pm->freel));
    pm->text=pm->align;
    pm->hiunit=pm->text+pm->size;
    pm->lounit=pm->ustart=pm->hiunit-pm->size/8/PPM_UNIT*7*PPM_UNIT;
    pm->glue=0;
    pm->orderfall=pm->maxorder;
    pm->runlen=pm->initrl=-(INT)((pm->maxorder < 12) ? pm->maxorder : 12)-1;
    pm->prevsucc=0;
    pm->hiunit-=PPM_UNIT;
    pm->minctx=pm->maxctx=pm->hiunit;
    SETSX(pm->minctx,0);
    SETNS(pm->minctx,256);
    SETSF(pm->minctx,256+1);
    pm->found=pm->lounit;
    SETST(pm->minctx,pm->lounit);
    pm->lounit+=U2B(256/2);
    for (i=0 ; i < 256 ; i++) {
        s=pm->found+i*PPM_SN;
        SSYM(s)=(UCHAR)i;
        SFRQ(s)=1;
        SETSUC(s,0);
    }
    for (i=0 ; i < 128 ; i++) {
        for (k=0 ; k < 8 ; k++) {
            v=(USHORT)(PPM_BINSCALE-ppminitbin[k]/(i+2));
            for (m=0 ; m < 64 ; m+=8) {
                pm->binsumm[i][k+m]=v;
            }
        }
    }
    for (i=0 ; i < 25 ; i++) {
        for (k=0 ; k < 16 ; k++) {
            pm->see[i][k].shift=PPM_PERBITS-4;
            pm->see[i][k].summ=(USHORT)((5*i+10) << (PPM_PERBITS-4));
            pm->see[i][k].count=4;
        }
    }
}

/* ppmfind - state of symbol sym in context c, 0 if it is not there */
static UINT
ppmfind(struct r29ppm *pm, UINT c, UINT sym)
{
    UINT n=CNS(c), s;

    if (n == 1) {
        s=ONE(c);
        return(SSYM(s) == sym ? s : 0);
    }
    for (s=CST(c) ; n > 0 ; n--, s+=PPM_SN) {
        if (SSYM(s) == sym) {
            return(s);
        }
    }
    return(0);
}

static UINT
ppmsuccs(struct r29ppm *pm, INT skip)   /* CreateSuccessors                */
{
    UINT c=pm->minctx, up=SSUC(pm->found), ps[PPM_MAXORDER+4];
    UINT numps=0, s, suc, upsym, upfreq, cf, s0, c1, one;

    if (!skip) {
        ps[numps++]=pm->found;
    }
    while (CSX(c) != 0) {
        c=CSX(c);
        if ((s=ppmfind(pm,c,SSYM(pm->found))) == 0) {
            return(0);
        }
        suc=SSUC(s);
        if (suc != up) {
            c=suc;
            if (numps == 0) {
                return(c);
            }
            break;
        }
        if (numps >= PPM_MAXORDER+4) {
            return(0);
        }
        ps[numps++]=s;
    }
    if (up == 0 || up >= pm->align+pm->size) {
        return(0);
    }
    upsym=PB(up)[0];
    if (CNS(c) == 1) {
        upfreq=SFRQ(ONE(c));
    }
    else {
        if ((s=ppmfind(pm,c,upsym)) == 0) {
            return(0);
        }
        cf=SFRQ(s)-1U;
        s0=CSF(c)-CNS(c)-cf;
        if (2*cf <= s0) {
            upfreq=1+(5*cf > s0);
        }
        else {
            if (s0 == 0) {
                return(0);
            }
            upfreq=1+(2*cf+3*s0-1)/(2*s0);
        }
    }
    while (numps != 0) {
        if (pm->hiunit != pm->lounit) {
            c1=(pm->hiunit-=PPM_UNIT);
        }
        else if (pm->freel[0] != 0) {
            c1=ppmrem(pm,0);
        }
        else if ((c1=ppmallocrare(pm,0)) == 0) {
            return(0);
        }
        SETNS(c1,1);
        one=ONE(c1);
        SSYM(one)=(UCHAR)upsym;
        SFRQ(one)=(UCHAR)upfreq;
        SETSUC(one,up+1);
        SETSX(c1,c);
        SETSUC(ps[--numps],c1);
        c=c1;
    }
    return(c);
}

static VOID
ppmupdate(struct r29ppm *pm)            /* UpdateModel                     */
{
    UINT fsuc=SSUC(pm->found), suc, c, s, s0, ns, ns1, cf, sf;
    UINT fsym=SSYM(pm->found), oldnu, i, ptr, old;

    if (SFRQ(pm->found) < PPM_MAXFREQ/4 && CSX(pm->minctx) != 0) {
        c=CSX(pm->minctx);
        if (CNS(c) == 1) {
            s=ONE(c);
            if (SFRQ(s) < 32) {
                SFRQ(s)++;
            }
        }
        else {
            s=CST(c);
            if (SSYM(s) != fsym) {
                if ((s=ppmfind(pm,c,fsym)) == 0) {
                    ppmrestart(pm);
                    return;
                }
                if (SFRQ(s) >= SFRQ(s-PPM_SN)) {
                    ppmswap(pm,s,s-PPM_SN);
                    s-=PPM_SN;
                }
            }
            if (SFRQ(s) < PPM_MAXFREQ-9) {
                SFRQ(s)+=2;
                SETSF(c,CSF(c)+2);
            }
        }
    }
    if (pm->orderfall == 0) {
        pm->minctx=pm->maxctx=ppmsuccs(pm,1);
        if (pm->minctx == 0) {
            ppmrestart(pm);
            return;
        }
        SETSUC(pm->found,pm->minctx);
        return;
    }
    PB(pm->text)[0]=(UCHAR)fsym;
    suc=++pm->text;
    if (pm->text >= pm->ustart) {
        ppmrestart(pm);
        return;
    }
    if (fsuc != 0) {
        if (fsuc <= suc) {
            if ((c=ppmsuccs(pm,0)) == 0) {
                ppmrestart(pm);
                return;
            }
            fsuc=c;
        }
        if (--pm->orderfall == 0) {
            suc=fsuc;
            pm->text-=(pm->maxctx != pm->minctx);
        }
    }
    else {
        SETSUC(pm->found,suc);
        fsuc=pm->minctx;
    }
    ns=CNS(pm->minctx);
    s0=CSF(pm->minctx)-ns-(SFRQ(pm->found)-1U);
    for (c=pm->maxctx ; c != pm->minctx ; c=CSX(c)) {
        if ((ns1=CNS(c)) != 1) {
            if ((ns1 & 1) == 0) {
                oldnu=ns1 >> 1;
                i=U2I(oldnu);
                if (i != U2I(oldnu+1)) {
                    if ((ptr=ppmalloc(pm,i+1)) == 0) {
                        ppmrestart(pm);
                        return;
                    }
                    old=CST(c);
                    memmove(PB(ptr),PB(old),U2B(oldnu));
                    ppmins(pm,old,i);
                    SETST(c,ptr);
                }
            }
            SETSF(c,CSF(c)+(2*ns1 < ns)
                  +2*((4*ns1 <= ns) & (CSF(c) <= 8*ns1)));
        }
        else {
            if ((s=ppmalloc(pm,0)) == 0) {
                ppmrestart(pm);
                return;
            }
            memmove(PB(s),PB(ONE(c)),PPM_SN);
            SETST(c,s);
            if (SFRQ(s) < PPM_MAXFREQ/4-1) {
                SFRQ(s)<<=1;
            }
            else {
                SFRQ(s)=PPM_MAXFREQ-4;
            }
            SETSF(c,SFRQ(s)+pm->initesc+(ns > 3));
        }
        cf=2*(UINT)SFRQ(pm->found)*(CSF(c)+6);
        sf=s0+CSF(c);
        if (cf < 6*sf) {
            cf=1+(cf > sf)+(cf >= 4*sf);
            SETSF(c,CSF(c)+3);
        }
        else {
            cf=4+(cf >= 9*sf)+(cf >= 12*sf)+(cf >= 15*sf);
            SETSF(c,CSF(c)+cf);
        }
        s=CST(c)+ns1*PPM_SN;
        SETSUC(s,suc);
        SSYM(s)=(UCHAR)fsym;
        SFRQ(s)=(UCHAR)cf;
        SETNS(c,ns1+1);
    }
    pm->maxctx=pm->minctx=fsuc;
}

static VOID
ppmrescale(struct r29ppm *pm)
{
    UINT stats=CST(pm->minctx), s=pm->found, s1;
    UINT i, adder, sumfreq, escfreq, numstats, n0, n1;
    UCHAR t[PPM_SN];

    memcpy(t,PB(s),PPM_SN);
    memmove(PB(stats+PPM_SN),PB(stats),s-stats);
    memcpy(PB(stats),t,PPM_SN);
    s=stats;
    escfreq=CSF(pm->minctx)-SFRQ(s);
    SFRQ(s)+=4;
    adder=(pm->orderfall != 0);
    SFRQ(s)=(UCHAR)((SFRQ(s)+adder) >> 1);
    sumfreq=SFRQ(s);
    i=CNS(pm->minctx)-1;
    do {
        s+=PPM_SN;
        escfreq-=SFRQ(s);
        SFRQ(s)=(UCHAR)((SFRQ(s)+adder) >> 1);
        sumfreq+=SFRQ(s);
        if (SFRQ(s) > SFRQ(s-PPM_SN)) {
            s1=s;
            memcpy(t,PB(s1),PPM_SN);
            do {
                memcpy(PB(s1),PB(s1-PPM_SN),PPM_SN);
                s1-=PPM_SN;
            } while (s1 != stats && t[1] > SFRQ(s1-PPM_SN));
            memcpy(PB(s1),t,PPM_SN);
        }
    } while (--i);
    if (SFRQ(s) == 0) {
        numstats=CNS(pm->minctx);
        do {
            i++;
            s-=PPM_SN;
        } while (SFRQ(s) == 0);
        escfreq+=i;
        SETNS(pm->minctx,numstats-i);
        if (CNS(pm->minctx) == 1) {
            memcpy(t,PB(stats),PPM_SN);
            do {
                t[1]=(UCHAR)(t[1]-(t[1] >> 1));
                escfreq>>=1;
            } while (escfreq > 1);
            ppmins(pm,stats,U2I((numstats+1) >> 1));
            pm->found=ONE(pm->minctx);
            memcpy(PB(pm->found),t,PPM_SN);
            return;
        }
        n0=(numstats+1) >> 1;
        n1=(CNS(pm->minctx)+1) >> 1;
        if (n0 != n1) {
            SETST(pm->minctx,ppmshrink(pm,stats,n0,n1));
        }
    }
    SETSF(pm->minctx,sumfreq+escfreq-(escfreq >> 1));
    pm->found=CST(pm->minctx);
}

static struct r29see *
ppmescfreq(struct r29ppm *pm, UINT nummasked, UINT *escfreq)
{
    struct r29see *see;
    UINT ns=CNS(pm->minctx), nonmasked=ns-nummasked, r;

    if (ns != 256) {
        see=pm->see[pm->ns2i[nonmasked-1]]
           +(nonmasked < (UINT)(CNS(CSX(pm->minctx))-ns))
           +2*(CSF(pm->minctx) < 11*ns)
           +4*(nummasked > nonmasked)
           +pm->hibits;
        r=see->summ >> see->shift;
        see->summ=(USHORT)(see->summ-r);
        *escfreq=r+(r == 0);
    }
    else {
        see=&pm->dummy;
        *escfreq=1;
    }
    return(see);
}

static VOID
ppmnext(struct r29ppm *pm)              /* NextContext                     */
{
    UINT c=SSUC(pm->found);

    if (pm->orderfall == 0 && c > pm->text) {
        pm->minctx=pm->maxctx=c;
    }
    else {
        ppmupdate(pm);
    }
}

static VOID
ppmupd1(struct r29ppm *pm)
{
    UINT s=pm->found;

    SFRQ(s)+=4;
    SETSF(pm->minctx,CSF(pm->minctx)+4);
    if (SFRQ(s) > SFRQ(s-PPM_SN)) {
        ppmswap(pm,s,s-PPM_SN);
        pm->found=s-=PPM_SN;
        if (SFRQ(s) > PPM_MAXFREQ) {
            ppmrescale(pm);
        }
    }
    ppmnext(pm);
}

static VOID
ppmupd10(struct r29ppm *pm)
{
    pm->prevsucc=(2*(UINT)SFRQ(pm->found) > CSF(pm->minctx));
    pm->runlen+=(INT)pm->prevsucc;
    SETSF(pm->minctx,CSF(pm->minctx)+4);
    SFRQ(pm->found)+=4;
    if (SFRQ(pm->found) > PPM_MAXFREQ) {
        ppmrescale(pm);
    }
    ppmnext(pm);
}

static VOID
ppmupdbin(struct r29ppm *pm)
{
    SFRQ(pm->found)=(UCHAR)(SFRQ(pm->found)+(SFRQ(pm->found) < 128));
    pm->prevsucc=1;
    pm->runlen++;
    ppmnext(pm);
}

static VOID
ppmupd2(struct r29ppm *pm)
{
    SETSF(pm->minctx,CSF(pm->minctx)+4);
    SFRQ(pm->found)+=4;
    if (SFRQ(pm->found) > PPM_MAXFREQ) {
        ppmrescale(pm);
    }
    pm->runlen=pm->initrl;
    ppmupdate(pm);
}

/* ----- RAR's range decoder ----- */

static UINT
rcbyte(struct r29ppm *pm)               /* next byte, 0 past the end       */
{
    struct r29in *b=pm->bi;
    UINT c=0;

    if (b->ip < b->n) {
        c=b->p[b->ip];
    }
    b->ip++;
    return(c);
}

static VOID
rcinit(struct r29ppm *pm)
{
    INT i;

    pm->low=0;
    pm->code=0;
    pm->range=0xFFFFFFFFU;
    for (i=0 ; i < 4 ; i++) {
        pm->code=(pm->code << 8) | rcbyte(pm);
    }
}

static VOID
rcnorm(struct r29ppm *pm)
{
    INT n;

    for (n=0 ; ; n++) {
        if ((pm->low ^ (pm->low+pm->range)) >= PPM_TOP) {
            if (pm->range >= PPM_BOT) {
                break;
            }
            pm->range=(0U-pm->low) & (PPM_BOT-1);
        }
        if (n >= 8 || pm->range == 0) {     /* only bad data gets here     */
            pm->bad=1;
            pm->range=PPM_BOT;
            break;
        }
        pm->code=(pm->code << 8) | rcbyte(pm);
        pm->range<<=8;
        pm->low<<=8;
    }
}

static UINT
rccount(struct r29ppm *pm, UINT total)  /* where the code is, of total     */
{
    if (total == 0 || (pm->range/=total) == 0) {
        pm->bad=1;
        pm->range=PPM_BOT;
        return(0xFFFFFFFFU);
    }
    return((pm->code-pm->low)/pm->range);
}

static VOID
rcdecode(struct r29ppm *pm, UINT start, UINT size)
{
    pm->low+=start*pm->range;
    pm->range*=size;
    rcnorm(pm);
}

static UINT
rcbit(struct r29ppm *pm, UINT size0)
{
    UINT v=rccount(pm,PPM_BINSCALE);

    if (v < size0) {
        rcdecode(pm,0,size0);
        return(0);
    }
    rcdecode(pm,size0,PPM_BINSCALE-size0);
    return(1);
}

#define SEEUPD(see)   if ((see)->shift < PPM_PERBITS && --(see)->count == 0) { \
                          (see)->summ=(USHORT)((see)->summ << 1);             \
                          (see)->count=(UCHAR)(3 << (see)->shift++);          \
                      }

/* ppmsym - next byte of the PPM block, or -1 */
static INT
ppmsym(struct r29ppm *pm)
{
    UCHAR mask[256];
    UINT ps[256];
    UINT s, i, j, n, count, hicnt, freqsum, num, nummasked, sym, idx;
    USHORT *prob;
    struct r29see *see;

    if (CNS(pm->minctx) != 1) {
        s=CST(pm->minctx);
        count=rccount(pm,CSF(pm->minctx));
        hicnt=SFRQ(s);
        if (count < hicnt) {
            rcdecode(pm,0,SFRQ(s));
            pm->found=s;
            sym=SSYM(s);
            ppmupd10(pm);
            return((INT)sym);
        }
        pm->prevsucc=0;
        i=CNS(pm->minctx)-1;
        do {
            s+=PPM_SN;
            if ((hicnt+=SFRQ(s)) > count) {
                rcdecode(pm,hicnt-SFRQ(s),SFRQ(s));
                pm->found=s;
                sym=SSYM(s);
                ppmupd1(pm);
                return((INT)sym);
            }
        } while (--i);
        if (count >= CSF(pm->minctx)) {
            return(-1);
        }
        pm->hibits=pm->hb2f[SSYM(pm->found)];
        rcdecode(pm,hicnt,CSF(pm->minctx)-hicnt);
        memset(mask,0xFF,sizeof(mask));
        mask[SSYM(s)]=0;
        i=CNS(pm->minctx)-1;
        do {
            s-=PPM_SN;
            mask[SSYM(s)]=0;
        } while (--i);
    }
    else {
        s=ONE(pm->minctx);
        idx=SFRQ(s)-1U;
        if (idx >= 128) {
            return(-1);
        }
        pm->hibits=pm->hb2f[SSYM(pm->found)];
        prob=&pm->binsumm[idx][pm->prevsucc
             +pm->ns2bs[CNS(CSX(pm->minctx))-1]
             +pm->hibits+2*pm->hb2f[SSYM(s)]
             +(pm->runlen < 0 ? 0x20 : 0)];
        if (rcbit(pm,*prob) == 0) {
            *prob=(USHORT)(*prob+(1 << PPM_INTBITS)-((*prob+32) >> 7));
            pm->found=s;
            sym=SSYM(s);
            ppmupdbin(pm);
            return((INT)sym);
        }
        *prob=(USHORT)(*prob-((*prob+32) >> 7));
        pm->initesc=ppmexpesc[*prob >> 10];
        memset(mask,0xFF,sizeof(mask));
        mask[SSYM(s)]=0;
        pm->prevsucc=0;
    }
    for (;;) {
        nummasked=CNS(pm->minctx);
        do {
            pm->orderfall++;
            if (CSX(pm->minctx) == 0) {
                return(-1);
            }
            pm->minctx=CSX(pm->minctx);
        } while (CNS(pm->minctx) == nummasked);
        if (CNS(pm->minctx) < nummasked) {
            return(-1);
        }
        hicnt=0;
        s=CST(pm->minctx);
        i=0;
        num=CNS(pm->minctx)-nummasked;
        for (j=CNS(pm->minctx) ; i != num ; s+=PPM_SN) {
            if (j-- == 0) {
                return(-1);
            }
            if (mask[SSYM(s)]) {
                hicnt+=SFRQ(s);
                ps[i++]=s;
            }
        }
        see=ppmescfreq(pm,nummasked,&freqsum);
        freqsum+=hicnt;
        count=rccount(pm,freqsum);
        if (count < hicnt) {
            for (n=0, hicnt=0 ; (hicnt+=SFRQ(ps[n])) <= count ; n++) {
                ;
            }
            s=ps[n];
            rcdecode(pm,hicnt-SFRQ(s),SFRQ(s));
            SEEUPD(see);
            pm->found=s;
            sym=SSYM(s);
            ppmupd2(pm);
            return((INT)sym);
        }
        if (count >= freqsum) {
            return(-1);
        }
        rcdecode(pm,hicnt,freqsum-hicnt);
        see->summ=(USHORT)(see->summ+freqsum);
        do {
            mask[SSYM(ps[--i])]=0;
        } while (i != 0);
    }
}

/* ppmstart - the header of a PPM block (the LZ bits are byte-aligned) */
static INT
ppmstart(struct r29 *s)
{
    struct r29ppm *pm=&s->pm;
    UINT flags, mb=0, order;
    UINT size;

    flags=bget(&s->bi,8);
    if (flags & 0x20) {
        mb=bget(&s->bi,8);
    }
    else if (!s->ppmok) {
        return(0);
    }
    if (flags & 0x40) {
        s->esc=(INT)bget(&s->bi,8);
    }
    pm->bi=&s->bi;
    pm->bad=0;
    rcinit(pm);
    if (flags & 0x20) {
        s->ppmok=0;
        order=(flags & 0x1F)+1;
        if (order > 16) {
            order=16+(order-16)*3;
        }
        if (order == 1 || mb+1 > R29_PPMMAX) {
            return(0);
        }
        size=(mb+1) << 20;
        if (pm->base == NULL || pm->size != size) {
            free(pm->base);
            pm->size=0;
            pm->align=4-(size & 3);
            if ((pm->base=(UCHAR *)malloc(pm->align+size+PPM_UNIT)) == NULL) {
                return(0);
            }
            pm->size=size;
        }
        pm->maxorder=order;
        pm->initesc=0;
        ppmrestart(pm);
        pm->dummy.shift=PPM_PERBITS;
        pm->dummy.summ=0;
        pm->dummy.count=64;
        s->ppmok=1;
    }
    s->ppmblock=1;
    return(!bover(&s->bi));
}

/* ppmchar - next byte of the PPM data, -1 on bad data */
static INT
ppmchar(struct r29 *s)
{
    INT c=ppmsym(&s->pm);

    if (s->pm.bad || c < 0) {
        s->ppmok=0;
        return(-1);
    }
    return(c);
}

/* ---------------------------------------------------------------------- */
/*  window and output                                                     */
/* ---------------------------------------------------------------------- */

/* r29grow - make the window big enough for this member */
static INT
r29grow(struct r29 *s, ULONG outlen, INT solid)
{
    ULONG need, n, i, from;
    UCHAR *w;

    need=2*R29_ROOM;
    if (solid) {
        need+=s->wfill;
    }
    if (outlen >= s->wcap) {
        need=s->wcap;
    }
    else {
        need+=outlen;
    }
    for (n=R29_MINWIN ; n < need && n < s->wcap ; n<<=1) {
        ;
    }
    if (n <= s->wsize) {
        return(1);
    }
    if ((w=(UCHAR *)malloc((size_t)n)) == NULL) {
        return(0);
    }
    from=(s->wptr-s->wfill) & s->wmask;
    for (i=0 ; i < s->wfill ; i++) {    /* history, oldest first           */
        w[i]=s->win[(from+i) & s->wmask];
    }
    free(s->win);
    s->win=w;
    s->wsize=n;
    s->wmask=n-1;
    s->wptr=s->wfill;
    return(1);
}

#define PUTB(s,c)     { (s)->win[(s)->wptr]=(UCHAR)(c);                      \
                        (s)->wptr=((s)->wptr+1) & (s)->wmask;                \
                        (s)->opos++;                                         \
                        if ((s)->wfill < (s)->wsize) (s)->wfill++; }

/* lzcopy - a match: len bytes from dist back */
static INT
lzcopy(struct r29 *s, UINT len, UINT dist)
{
    ULONG d=s->wptr, f, n=len;
    UCHAR *w=s->win, *dp;
    const UCHAR *sp;

    if (dist == 0 || dist > s->wfill || n > s->outlen-s->opos) {
        return(0);
    }
    f=(d-dist) & s->wmask;
    s->opos+=n;
    s->wfill+=n;
    if (s->wfill > s->wsize) {
        s->wfill=s->wsize;
    }
    if (f+n <= s->wsize && d+n <= s->wsize) {
        dp=w+d;
        sp=w+f;
        while (n-- > 0) {
            *dp++=*sp++;
        }
        s->wptr=(d+len) & s->wmask;
    }
    else {
        while (n-- > 0) {
            w[d]=w[f];
            d=(d+1) & s->wmask;
            f=(f+1) & s->wmask;
        }
        s->wptr=d;
    }
    return(1);
}

/* r29raw - n bytes of the window to out as they are */
static VOID
r29raw(struct r29 *s, ULONG n)
{
    ULONG w=(s->obase+s->odone) & s->wmask, k;

    while (n > 0) {
        k=s->wsize-w;
        if (k > n) {
            k=n;
        }
        memcpy(s->out+s->odone,s->win+w,(size_t)k);
        s->odone+=k;
        n-=k;
        w=(w+k) & s->wmask;
    }
}

/* ---------------------------------------------------------------------- */
/*  the standard filters                                                  */
/* ---------------------------------------------------------------------- */

static VOID
fe8(UCHAR *d, UINT len, UINT pos, INT e9)  /* x86 CALL (and JMP)           */
{
    UINT i=0, off, a;

    while (i < len-4) {
        a=d[i++];
        if (a == 0xE8 || (e9 && a == 0xE9)) {
            off=i+pos;
            a=g32(d+i);
            if (a & 0x80000000U) {
                if (((a+off) & 0x80000000U) == 0) {
                    p32(d+i,a+0x1000000U);
                }
            }
            else if ((a-0x1000000U) & 0x80000000U) {
                p32(d+i,a-off);
            }
            i+=4;
        }
    }
}

static UINT
itget(const UCHAR *d, UINT bit, UINT n) /* n bits at bit of a bundle       */
{
    return((g32(d+(bit >> 3)) >> (bit & 7)) & (0xFFFFFFFFU >> (32-n)));
}

static VOID
itput(UCHAR *d, UINT v, UINT bit, UINT n)
{
    UINT a=bit >> 3, sh=bit & 7, keep, j;

    keep=~((0xFFFFFFFFU >> (32-n)) << sh);
    v<<=sh;
    for (j=0 ; j < 4 ; j++) {
        d[a+j]=(UCHAR)((d[a+j] & keep) | v);
        keep=(keep >> 8) | 0xFF000000U;
        v>>=8;
    }
}

static VOID
fitanium(UCHAR *d, UINT len, UINT pos)  /* IA-64 branch bundles            */
{
    static const UCHAR masks[16]={4,4,6,6,0,0,7,7,4,4,0,0,4,4,0,0};
    UINT i, k, sp, o, fo=pos >> 4;
    INT b;

    for (i=0 ; i < len-21 ; i+=16, fo++) {
        b=(INT)(d[i] & 0x1F)-0x10;
        if (b >= 0 && masks[b] != 0) {
            for (k=0 ; k <= 2 ; k++) {
                if (masks[b] & (1 << k)) {
                    sp=k*41+5;
                    if (itget(d+i,sp+37,4) == 5) {
                        o=itget(d+i,sp+13,20);
                        itput(d+i,(o-fo) & 0xFFFFFU,sp+13,20);
                    }
                }
            }
        }
    }
}

static VOID
fdelta(UCHAR *d, UINT len, UINT nch)    /* bytes of nch interleaved lanes  */
{
    UINT c, i, src=0;
    UCHAR prev;

    for (c=0 ; c < nch ; c++) {
        prev=0;
        for (i=len+c ; i < 2*len ; i+=nch) {
            prev=(UCHAR)(prev-d[src++]);
            d[i]=prev;
        }
    }
}

static INT
iabs(INT v)
{
    return(v < 0 ? -v : v);
}

static VOID
frgb(UCHAR *d, UINT len, UINT width, UINT posr)  /* 24-bit pictures       */
{
    UCHAR *dst=d+len;
    const UCHAR *src=d;
    UINT c, i;
    INT prev, up, upl, pa, pb, pc, pred;

    for (c=0 ; c < 3 ; c++) {
        prev=0;
        for (i=c ; i < len ; i+=3) {
            if (i >= width+3) {
                up=dst[i-width];
                upl=dst[i-width-3];
                pred=prev+up-upl;
                pa=iabs(pred-prev);
                pb=iabs(pred-up);
                pc=iabs(pred-upl);
                if (pa <= pb && pa <= pc) {
                    pred=prev;
                }
                else if (pb <= pc) {
                    pred=up;
                }
                else {
                    pred=upl;
                }
            }
            else {
                pred=prev;
            }
            prev=(UCHAR)(pred-*src++);
            dst[i]=(UCHAR)prev;
        }
    }
    for (i=posr ; i+2 < len ; i+=3) {
        dst[i]=(UCHAR)(dst[i]+dst[i+1]);
        dst[i+2]=(UCHAR)(dst[i+2]+dst[i+1]);
    }
}

static VOID
faudio(UCHAR *d, UINT len, UINT nch)    /* 8-bit audio lanes               */
{
    UCHAR *dst=d+len;
    const UCHAR *src=d;
    UINT c, i, n, j, mind, mini, dif[7], prevb, pred;
    INT d1, d2, d3, k1, k2, k3, prevd, v;

    for (c=0 ; c < nch ; c++) {
        prevb=0;
        prevd=0;
        d1=d2=d3=0;
        k1=k2=k3=0;
        memset(dif,0,sizeof(dif));
        for (i=c, n=0 ; i < len ; i+=nch, n++) {
            d3=d2;
            d2=prevd-d1;
            d1=prevd;
            pred=8*prevb+(UINT)(k1*d1+k2*d2+k3*d3);
            pred=(pred >> 3) & 0xFF;
            v=*src++;
            pred=(pred-(UINT)v) & 0xFF;
            dst[i]=(UCHAR)pred;
            prevd=(INT)(signed char)(UCHAR)(pred-prevb);
            prevb=pred;
            v=(INT)(signed char)(UCHAR)v*8;
            dif[0]+=(UINT)iabs(v);
            dif[1]+=(UINT)iabs(v-d1);
            dif[2]+=(UINT)iabs(v+d1);
            dif[3]+=(UINT)iabs(v-d2);
            dif[4]+=(UINT)iabs(v+d2);
            dif[5]+=(UINT)iabs(v-d3);
            dif[6]+=(UINT)iabs(v+d3);
            if ((n & 0x1F) == 0) {
                mind=dif[0];
                mini=0;
                dif[0]=0;
                for (j=1 ; j < 7 ; j++) {
                    if (dif[j] < mind) {
                        mind=dif[j];
                        mini=j;
                    }
                    dif[j]=0;
                }
                switch (mini) {
                case 1: if (k1 >= -16) k1--; break;
                case 2: if (k1 < 16) k1++; break;
                case 3: if (k2 >= -16) k2--; break;
                case 4: if (k2 < 16) k2++; break;
                case 5: if (k3 >= -16) k3--; break;
                case 6: if (k3 < 16) k3++; break;
                }
            }
        }
    }
}

/* r29exec - one filter on the block in s->vm; *off: where the result is */
static INT
r29exec(struct r29 *s, const struct r29flt *f, ULONG *off)
{
    UINT len=(UINT)f->len, pos=(UINT)s->odone;

    if (f->r[4] != len) {
        return(0);
    }
    switch (f->type) {
    case F_E8:
    case F_E8E9:
        if (len < 4) {
            return(0);
        }
        fe8(s->vm,len,pos,f->type == F_E8E9);
        *off=0;
        return(1);
    case F_ITANIUM:
        if (len < 21) {
            return(0);
        }
        fitanium(s->vm,len,pos);
        *off=0;
        return(1);
    case F_DELTA:
        if (len > R29_VMSIZE/2 || f->r[0] == 0 || f->r[0] > 1024) {
            return(0);
        }
        fdelta(s->vm,len,f->r[0]);
        *off=len;
        return(1);
    case F_RGB:
        if (len > R29_VMSIZE/2 || len < 3 || f->r[0] < 3
            || f->r[0]-3 > len || f->r[1] > 2) {
            return(0);
        }
        frgb(s->vm,len,f->r[0]-3,f->r[1]);
        *off=len;
        return(1);
    case F_AUDIO:
        if (len > R29_VMSIZE/2 || f->r[0] == 0 || f->r[0] > 128) {
            return(0);
        }
        faudio(s->vm,len,f->r[0]);
        *off=len;
        return(1);
    }
    return(0);
}

/* r29runflt - the first waiting filter (and those chained to it) */
static INT
r29runflt(struct r29 *s)
{
    const struct r29flt *f=&s->flt[0];
    ULONG len=f->len, w, k, i, off=0;
    UINT n;

    if (len == 0 || len > R29_VMSIZE) {
        return(0);
    }
    if (s->vm == NULL
        && (s->vm=(UCHAR *)calloc((size_t)R29_VMSIZE+4,1)) == NULL) {
        return(0);
    }
    w=(s->obase+s->odone) & s->wmask;
    for (i=0 ; i < len ; i+=k) {
        k=s->wsize-w;
        if (k > len-i) {
            k=len-i;
        }
        memcpy(s->vm+i,s->win+w,(size_t)k);
        w=(w+k) & s->wmask;
    }
    if (!r29exec(s,f,&off)) {
        return(0);
    }
    for (n=1 ; n < s->nflt ; n++) {
        if (s->flt[n].start != f->start || s->flt[n].len != len) {
            break;
        }
        if (off != 0) {
            memmove(s->vm,s->vm+off,(size_t)len);
        }
        if (!r29exec(s,&s->flt[n],&off)) {
            return(0);
        }
    }
    memcpy(s->out+s->odone,s->vm+off,(size_t)len);
    s->odone+=len;
    s->nflt-=n;
    memmove(s->flt,s->flt+n,s->nflt*sizeof(*s->flt));
    return(1);
}

/* r29flush - write what is decoded, running the filters that are due */
static INT
r29flush(struct r29 *s)
{
    const struct r29flt *f;
    ULONG e;

    while (s->odone < s->opos) {
        if (s->nflt == 0) {
            r29raw(s,s->opos-s->odone);
            break;
        }
        f=&s->flt[0];
        if (f->start < s->odone) {
            return(0);
        }
        if (f->start > s->odone) {
            e=f->start < s->opos ? f->start : s->opos;
            r29raw(s,e-s->odone);
            continue;
        }
        if (s->opos-s->odone < f->len) {
            break;                      /* its block is not all there yet  */
        }
        if (!r29runflt(s)) {
            return(0);
        }
    }
    return(1);
}

/* r29filter - a filter definition (AddVMCode) */
static INT
r29filter(struct r29 *s, UINT first, const UCHAR *code, ULONG len)
{
    struct r29in b;
    struct r29flt *f, *nf;
    UINT num, isnew, r[7], i, m, x, v, csize, gsize, crc, type;
    ULONG bs, blen, nmax, lim;

    b.p=code;
    b.n=len;
    b.ip=0;
    b.ib=0;
    if (first & 0x80) {
        num=rdnum(&b);
        if (num == 0) {
            s->nprog=0;
            s->nflt=0;
        }
        else {
            num--;
        }
    }
    else {
        num=s->lastprog;
    }
    if (num > s->nprog || num >= R29_MAXPROG) {
        return(0);
    }
    s->lastprog=num;
    isnew=(num == s->nprog);
    lim=s->outlen-s->opos;              /* the block must be in the member */
    bs=rdnum(&b);
    if (bs > lim) {
        return(0);
    }
    if (first & 0x40) {
        if (258 > lim-bs) {
            return(0);
        }
        bs+=258;
    }
    if (first & 0x20) {
        blen=rdnum(&b);
    }
    else {
        blen=isnew ? 0 : s->prog[num].oldlen;
    }
    if (blen > lim-bs) {
        return(0);
    }
    memset(r,0,sizeof(r));
    r[3]=0x3C000U;
    r[4]=(UINT)blen;
    if (first & 0x10) {
        m=bget(&b,7);
        for (i=0 ; i < 7 ; i++) {
            if (m & (1U << i)) {
                r[i]=rdnum(&b);
            }
        }
    }
    if (isnew) {
        csize=rdnum(&b);
        if (csize == 0 || csize >= 0x10000U || b.ip >= b.n
            || csize > b.n-b.ip) {
            return(0);
        }
        crc=0xFFFFFFFFU;
        x=0;
        for (i=0 ; i < csize ; i++) {
            v=bget(&b,8);
            x^=v;
            crc=crcbyte(crc,v);
        }
        crc=~crc;
        if (x != 0 || bover(&b)) {      /* first byte: XOR of the others   */
            return(0);
        }
        if (csize == 53 && crc == 0xAD576887U) {
            type=F_E8;
        }
        else if (csize == 57 && crc == 0x3CD7E57EU) {
            type=F_E8E9;
        }
        else if (csize == 120 && crc == 0x3769893FU) {
            type=F_ITANIUM;
        }
        else if (csize == 29 && crc == 0x0E06077DU) {
            type=F_DELTA;
        }
        else if (csize == 149 && crc == 0x1C2C5DC8U) {
            type=F_RGB;
        }
        else if (csize == 216 && crc == 0xBC85E701U) {
            type=F_AUDIO;
        }
        else {
            return(0);                  /* not a program we know           */
        }
        if (s->prog == NULL && (s->prog=(struct r29prog *)
             malloc(R29_MAXPROG*sizeof(*s->prog))) == NULL) {
            return(0);
        }
        s->prog[num].type=(INT)type;
        s->nprog++;
    }
    s->prog[num].oldlen=blen;
    if (first & 0x08) {
        gsize=rdnum(&b);
        if (gsize > 0x2000U-0x40U) {
            return(0);
        }
        b.ip+=gsize;                    /* global data: not used by these  */
    }
    if (bover(&b)) {
        return(0);
    }
    if (s->nflt >= s->maxflt) {
        if (s->maxflt >= R29_MAXFLT) {
            return(0);
        }
        nmax=s->maxflt == 0 ? 16 : 2*(ULONG)s->maxflt;
        nf=(struct r29flt *)malloc((size_t)nmax*sizeof(*nf));
        if (nf == NULL) {
            return(0);
        }
        if (s->nflt > 0) {
            memcpy(nf,s->flt,s->nflt*sizeof(*nf));
        }
        free(s->flt);
        s->flt=nf;
        s->maxflt=(UINT)nmax;
    }
    f=&s->flt[s->nflt++];
    f->type=s->prog[num].type;
    f->start=s->opos+bs;
    f->len=blen;
    memcpy(f->r,r,sizeof(r));
    return(1);
}

/* r29vmcode - read a filter definition from the LZ (ppm 0) or PPM data */
static INT
r29vmcode(struct r29 *s, INT ppm)
{
    ULONG len, i;
    INT c, c2;
    UINT first;

    if (s->code == NULL && (s->code=(UCHAR *)malloc(0x10000)) == NULL) {
        return(0);
    }
    if (ppm) {
        if ((c=ppmchar(s)) < 0) {
            return(0);
        }
        first=(UINT)c;
        len=(first & 7)+1;
        if (len == 7) {
            if ((c=ppmchar(s)) < 0) {
                return(0);
            }
            len=(ULONG)c+7;
        }
        else if (len == 8) {
            if ((c=ppmchar(s)) < 0 || (c2=ppmchar(s)) < 0) {
                return(0);
            }
            len=((ULONG)c << 8) | (ULONG)c2;
        }
        if (len == 0) {
            return(0);
        }
        for (i=0 ; i < len ; i++) {
            if ((c=ppmchar(s)) < 0) {
                return(0);
            }
            s->code[i]=(UCHAR)c;
        }
    }
    else {
        first=bget(&s->bi,8);
        len=(first & 7)+1;
        if (len == 7) {
            len=bget(&s->bi,8)+7;
        }
        else if (len == 8) {
            len=bget(&s->bi,16);
        }
        if (len == 0 || len > (s->bi.n-s->bi.ip)+1) {
            return(0);
        }
        for (i=0 ; i < len ; i++) {
            s->code[i]=(UCHAR)bget(&s->bi,8);
        }
        if (bover(&s->bi)) {
            return(0);
        }
    }
    return(r29filter(s,first,s->code,len));
}

/* ---------------------------------------------------------------------- */
/*  tables and the decoding loop                                          */
/* ---------------------------------------------------------------------- */

/* r29tables - start of a block: PPM header or new Huffman tables */
static INT
r29tables(struct r29 *s)
{
    struct r29huf *pre=&s->hlen;        /* lent while the tables are read  */
    UCHAR bl[R29_BC], tab[R29_TABS];
    UINT i, l, z, n, v;
    INT c;

    if (s->bi.ib != 0) {                /* byte boundary                   */
        s->bi.ib=0;
        s->bi.ip++;
    }
    v=bpeek(&s->bi);
    if (v & 0x8000U) {
        return(ppmstart(s));
    }
    s->ppmblock=0;
    s->lowdist=0;
    s->lowrep=0;
    if (!(v & 0x4000U)) {
        memset(s->oldtab,0,sizeof(s->oldtab));
    }
    badd(&s->bi,2);
    for (i=0 ; i < R29_BC ; ) {
        l=bget(&s->bi,4);
        if (l == 15) {
            z=bget(&s->bi,4);
            if (z == 0) {
                bl[i++]=15;
            }
            else {
                for (z+=2 ; z > 0 && i < R29_BC ; z--) {
                    bl[i++]=0;
                }
            }
        }
        else {
            bl[i++]=(UCHAR)l;
        }
    }
    if (!hufmake(pre,bl,R29_BC)) {
        return(0);
    }
    for (i=0 ; i < R29_TABS ; ) {
        if (bover(&s->bi) || (c=hufget(&s->bi,pre)) < 0) {
            return(0);
        }
        if (c < 16) {
            tab[i]=(UCHAR)((c+s->oldtab[i]) & 0xF);
            i++;
        }
        else if (c < 18) {
            n=(c == 16) ? bget(&s->bi,3)+3 : bget(&s->bi,7)+11;
            if (i == 0) {
                return(0);
            }
            for ( ; n > 0 && i < R29_TABS ; n--, i++) {
                tab[i]=tab[i-1];
            }
        }
        else {
            n=(c == 18) ? bget(&s->bi,3)+3 : bget(&s->bi,7)+11;
            for ( ; n > 0 && i < R29_TABS ; n--) {
                tab[i++]=0;
            }
        }
    }
    s->tabread=1;
    if (bover(&s->bi)
        || !hufmake(&s->hmain,tab,R29_NC)
        || !hufmake(&s->hdist,tab+R29_NC,R29_DC)
        || !hufmake(&s->hlow,tab+R29_NC+R29_DC,R29_LDC)
        || !hufmake(&s->hlen,tab+R29_NC+R29_DC+R29_LDC,R29_RC)) {
        memset(&s->hmain,0,sizeof(s->hmain));
        s->tabread=0;
        return(0);
    }
    memcpy(s->oldtab,tab,sizeof(s->oldtab));
    return(1);
}

/* r29endblk - LZ symbol 256: 0 bad, 1 go on, 2 end of the member */
static INT
r29endblk(struct r29 *s)
{
    UINT v=bpeek(&s->bi);

    if (v & 0x8000U) {                  /* new tables right here           */
        badd(&s->bi,1);
        s->tabread=0;
        return(r29tables(s));
    }
    badd(&s->bi,2);                     /* end of file, tables now or next */
    s->tabread=!(v & 0x4000U);
    return(2);
}

/* r29ppmesc - the code after the escape byte in a PPM block */
static INT
r29ppmesc(struct r29 *s)
{
    INT c, k;
    UINT d, l;

    if ((c=ppmchar(s)) < 0) {
        return(0);
    }
    switch (c) {
    case 0:                             /* end of the PPM block            */
        return(r29tables(s));
    case 2:                             /* end of the file                 */
        return(2);
    case 3:
        return(r29vmcode(s,1));
    case 4:                             /* a long match                    */
        for (k=0, d=0 ; k < 3 ; k++) {
            if ((c=ppmchar(s)) < 0) {
                return(0);
            }
            d=(d << 8)+(UINT)c;
        }
        if ((c=ppmchar(s)) < 0) {
            return(0);
        }
        l=(UINT)c;
        return(lzcopy(s,l+32,d+2));
    case 5:                             /* a run                           */
        if ((c=ppmchar(s)) < 0) {
            return(0);
        }
        return(lzcopy(s,(UINT)c+4,1));
    default:                            /* the escape byte itself          */
        PUTB(s,s->esc);
        return(1);
    }
}

/* r29loop - decode until the member is complete */
static INT
r29loop(struct r29 *s)
{
    struct r29in *b=&s->bi;
    INT c;
    UINT len, dist, k, l, i, slot;

    while (s->opos < s->outlen) {
        if (s->opos-s->odone > s->wsize-R29_ROOM) {
            if (!r29flush(s) || s->opos-s->odone > s->wsize-R29_ROOM) {
                return(0);
            }
        }
        if (bover(b)) {
            return(0);
        }
        if (s->ppmblock) {
            if ((c=ppmchar(s)) < 0) {
                return(0);
            }
            if (c != s->esc) {
                PUTB(s,c);
                continue;
            }
            if (r29ppmesc(s) != 1) {
                return(0);              /* bad, or the file ended early    */
            }
            continue;
        }
        if ((c=hufget(b,&s->hmain)) < 0) {
            return(0);
        }
        if (c < 256) {
            PUTB(s,c);
            continue;
        }
        if (c >= 271) {                 /* length slot, then distance      */
            k=(UINT)c-271;
            len=lbase[k]+3;
            if (lbits[k] > 0) {
                len+=bget(b,lbits[k]);
            }
            if ((c=hufget(b,&s->hdist)) < 0) {
                return(0);
            }
            slot=(UINT)c;
            dist=dbase[slot]+1;
            l=dbits[slot];
            if (l > 0) {
                if (slot > 9) {
                    if (l > 4) {
                        dist+=bget(b,l-4) << 4;
                    }
                    if (s->lowrep > 0) {
                        s->lowrep--;
                        dist+=s->lowdist;
                    }
                    else {
                        if ((c=hufget(b,&s->hlow)) < 0) {
                            return(0);
                        }
                        if (c == 16) {
                            s->lowrep=15;
                            dist+=s->lowdist;
                        }
                        else {
                            dist+=(UINT)c;
                            s->lowdist=(UINT)c;
                        }
                    }
                }
                else {
                    dist+=bget(b,l);
                }
            }
            if (dist >= 0x2000) {
                len++;
                if (dist >= 0x40000) {
                    len++;
                }
            }
        }
        else if (c == 256) {
            if (r29endblk(s) != 1) {
                return(0);              /* bad, or the file ended early    */
            }
            continue;
        }
        else if (c == 257) {
            if (!r29vmcode(s,0)) {
                return(0);
            }
            continue;
        }
        else if (c == 258) {            /* the last match again            */
            if (s->lastlen != 0 && !lzcopy(s,s->lastlen,s->olddist[0])) {
                return(0);
            }
            continue;
        }
        else if (c < 263) {             /* an old distance, new length     */
            i=(UINT)c-259;
            dist=s->olddist[i];
            for ( ; i > 0 ; i--) {
                s->olddist[i]=s->olddist[i-1];
            }
            s->olddist[0]=dist;
            if ((c=hufget(b,&s->hlen)) < 0) {
                return(0);
            }
            k=(UINT)c;
            len=lbase[k]+2;
            if (lbits[k] > 0) {
                len+=bget(b,lbits[k]);
            }
            s->lastlen=len;
            if (!lzcopy(s,len,dist)) {
                return(0);
            }
            continue;
        }
        else {                          /* 263..270: short distance, len 2 */
            k=(UINT)c-263;
            dist=sdbase[k]+1+bget(b,sdbits[k]);
            len=2;
        }
        s->olddist[3]=s->olddist[2];
        s->olddist[2]=s->olddist[1];
        s->olddist[1]=s->olddist[0];
        s->olddist[0]=dist;
        s->lastlen=len;
        if (!lzcopy(s,len,dist)) {
            return(0);
        }
    }
    return(1);
}

/* r29tail - after the last byte: take the end-of-file code if it is there,
   so that the next solid member finds the stream where it expects it */
static VOID
r29tail(struct r29 *s)
{
    struct r29in save;
    INT c;
    UINT v;

    if (s->ppmblock) {
        if (s->bi.ip >= s->bi.n || (c=ppmchar(s)) < 0 || c != s->esc
            || (c=ppmchar(s)) < 0) {
            return;
        }
        if (c == 0 && r29tables(s) && !s->ppmblock) {
            r29tail(s);
        }
        return;
    }
    save=s->bi;
    if (bover(&s->bi) || hufget(&s->bi,&s->hmain) != 256) {
        s->bi=save;
        return;
    }
    v=bpeek(&s->bi);
    if (v & 0x8000U) {
        badd(&s->bi,1);
        s->tabread=0;
        if (!bover(&s->bi)) {
            (VOID)r29tables(s);
        }
    }
    else {
        badd(&s->bi,2);
        s->tabread=!(v & 0x4000U);
    }
}

/* r29reset - a non-solid start */
static VOID
r29reset(struct r29 *s)
{
    s->wptr=0;
    s->wfill=0;
    memset(s->oldtab,0,sizeof(s->oldtab));
    memset(&s->hmain,0,sizeof(s->hmain));
    memset(s->olddist,0,sizeof(s->olddist));
    s->lastlen=0;
    s->lowdist=0;
    s->lowrep=0;
    s->tabread=0;
    s->ppmblock=0;
    s->ppmok=0;
    s->esc=2;
    s->nprog=0;
    s->lastprog=0;
    s->nflt=0;
}

/* ---------------------------------------------------------------------- */
/*  the interface of DBSRAR.H                                             */
/* ---------------------------------------------------------------------- */

VOID *
dbsRar29New(ULONG maxwin)
{
    struct r29 *s;
    ULONG n, b;
    UINT i;

    if (maxwin < R29_MINWIN) {
        return(NULL);
    }
    if (!basesdone) {
        for (i=0, b=0 ; i < R29_RC ; i++) {
            lbase[i]=(UINT)b;
            b+=1UL << lbits[i];
        }
        for (i=0, b=0 ; i < R29_DC ; i++) {
            dbase[i]=(UINT)b;
            b+=1UL << dbits[i];
        }
        basesdone=1;
    }
    if ((s=(struct r29 *)calloc(1,sizeof(*s))) == NULL) {
        return(NULL);
    }
    for (n=R29_MINWIN ; 2*n <= maxwin && 2*n <= R29_MAXWIN ; n<<=1) {
        ;
    }
    s->wcap=n;
    ppmtables(&s->pm);
    r29reset(s);
    return(s);
}

INT
dbsRar29Run(VOID *st, const UCHAR *in, ULONG inlen,
            UCHAR *out, ULONG outlen, INT solid)
{
    struct r29 *s=(struct r29 *)st;

    if (s == NULL || (in == NULL && inlen != 0)
        || (out == NULL && outlen != 0)) {
        return(0);
    }
    if (solid && s->begun && !s->ok) {
        return(0);                      /* the member before went wrong    */
    }
    if (!solid || !s->begun) {
        r29reset(s);
    }
    s->begun=1;
    s->ok=0;
    s->nflt=0;                          /* filters never span members      */
    if (!r29grow(s,outlen,solid)) {
        return(0);
    }
    s->bi.p=in;
    s->bi.n=inlen;
    s->bi.ip=0;
    s->bi.ib=0;
    s->out=out;
    s->outlen=outlen;
    s->opos=0;
    s->odone=0;
    s->obase=s->wptr;
    if (outlen == 0 && inlen == 0) {
        s->ok=1;
        return(1);
    }
    if (!s->tabread && !r29tables(s)) {
        return(0);
    }
    if (!r29loop(s) || !r29flush(s) || s->nflt != 0 || s->odone != outlen
        || bover(&s->bi)) {
        return(0);
    }
    r29tail(s);
    s->ok=1;
    return(1);
}

VOID
dbsRar29Free(VOID *st)
{
    struct r29 *s=(struct r29 *)st;

    if (s != NULL) {
        free(s->win);
        free(s->pm.base);
        free(s->prog);
        free(s->flt);
        free(s->vm);
        free(s->code);
        free(s);
    }
}
