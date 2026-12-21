/****************************************************************************
 *                                                                          *
 *   DBSMail - FidoNet mailer / tosser for Worldgroup               v2.10d  *
 *                                                                          *
 *   DBSRAR50.C - RAR 5.x (unpack version 50) decoder                       *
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
   The packed data of a RAR 5 member is a row of blocks.  Each block starts
   on a byte with a small header (flags, a check byte and a 1 to 3 byte
   length); the flags say whether new Huffman tables come first and whether
   this is the last block of the member.  The bits inside a block are read
   from the high bit of each byte down.

   The decoded bytes go into the window (the LZ history, kept across members
   of a solid archive) and at the same time into the caller's buffer.  The
   filters (DELTA, E8, E8E9, ARM) are declared ahead of the bytes they cover
   and run on the caller's buffer as soon as all of their bytes are there;
   the window keeps the unfiltered bytes the matches refer to.

   The window is only as big as the data needs: a member that is not solid
   gets min(dictionary, member size), and a solid member grows it, never past
   the dictionary size the header gave.  Dictionaries above 2 GB are refused
   (the distance codes for them do not fit 32 bits here), and with them the
   "version 1" streams of RAR 7, which have 80 distance codes instead of 64
   but are only written for dictionaries above 4 GB.

   Nothing coming from the archive is trusted: every table, length,
   distance and filter is checked, and any fault makes Run return 0.
*/

#include <stdlib.h>
#include <string.h>
#include "DBSRAR.H"

#define M32(x)        ((x)&0xFFFFFFFFUL)

#define R5_BC         20                /* codes of the pre-table          */
#define R5_NC         306               /* main: literals, commands, lengths*/
#define R5_DC         64                /* distance slots                  */
#define R5_DCX        80                /* distance slots, version 1       */
#define R5_LDC        16                /* low four distance bits          */
#define R5_RC         44                /* lengths of repeated distances   */
#define R5_ALL        (R5_NC+R5_DCX+R5_LDC+R5_RC)
#define R5_QMAX       10                /* bits of the quickest lookup     */

#define R5_MAXDICT    0x80000000UL      /* biggest window we hold          */
#define R5_MINWIN     0x10000UL         /* smallest window we bother with  */
#define R5_MAXFLT     1024              /* filters waiting at one time     */
#define R5_MAXFLEN    0x400000UL        /* longest filter block            */
#define R5_NOFLT      0xFFFFFFFFUL

#define F_DELTA       0
#define F_E8          1
#define F_E8E9        2
#define F_ARM         3

struct r5huf {                          /* one canonical Huffman code      */
    ULONG lim[16];                      /* codes up to this length end here*/
    UINT pos[16];                       /* first symbol of each length     */
    UINT qbits;                         /* bits of the quick lookup        */
    UINT nsym;
    USHORT sym[R5_NC];                  /* symbols by length, then value   */
    USHORT qsym[1<<R5_QMAX];
    UCHAR qlen[1<<R5_QMAX];             /* 0: no code this short           */
};

struct r5flt {                          /* a filter waiting for its data   */
    ULONG start, len;                   /* in bytes of the member          */
    UINT type, chan;
};

struct r5 {
    ULONG dict;                         /* dictionary size of the stream   */
    UINT ndc;                           /* distance slots: 64 (or 80)      */
    UCHAR *win;
    ULONG cap;                          /* bytes allocated to win          */
    ULONG wpos;                         /* next byte of win to write       */
    ULONG hist;                         /* bytes of win holding history    */
    INT broken;                         /* last member failed: no solid    */
    INT tabok;                          /* tables have been read           */
    ULONG rep[4];                       /* recent distances                */
    ULONG lastlen;
    /* the member being decoded */
    const UCHAR *in;
    ULONG inlen, ip;                    /* input, byte position            */
    UINT ib;                            /* bits used of in[ip]             */
    UCHAR *out;
    ULONG outlen, op;
    struct r5flt flt[R5_MAXFLT];
    UINT fhead, fcnt;
    ULONG fend;                         /* end of the last filter declared */
    ULONG fnext;                        /* end of the first one waiting    */
    struct r5huf main, dist, low, rlen;
};

/* ------------------------------------------------------------------ */

/*
 * r5peek - the next 32 bits of the input, first bit at the top (bits past
 *          the end of the input read as 0)
 */
static ULONG
r5peek(struct r5 *s)
{
    const UCHAR *p;
    ULONG v;
    UINT i;

    if (s->ip < s->inlen && s->inlen-s->ip >= 4) {
        p=s->in+(size_t)s->ip;
        v=((ULONG)p[0] << 24) | ((ULONG)p[1] << 16) | ((ULONG)p[2] << 8)
         | (ULONG)p[3];
    }
    else {
        v=0;
        for (i=0 ; i < 4 ; i++) {
            v<<=8;
            if (s->ip+i < s->inlen) {
                v|=s->in[(size_t)(s->ip+i)];
            }
        }
    }
    return(M32(v << s->ib));
}

static VOID
r5skip(struct r5 *s, UINT n)
{
    n+=s->ib;
    s->ip+=n >> 3;
    s->ib=n&7;
}

/*
 * r5bits - read n bits (0 to 25)
 */
static ULONG
r5bits(struct r5 *s, UINT n)
{
    ULONG v;

    if (n == 0) {
        return(0);
    }
    v=r5peek(s) >> (32-n);
    r5skip(s,n);
    return(v);
}

/*
 * r5mkhuf - build a decoding table from code lengths, 0 if the lengths
 *           do not make a prefix code
 */
static INT
r5mkhuf(struct r5huf *h,                /* table to build                  */
        const UCHAR *len,               /* code length of each symbol      */
        UINT n,                         /* number of symbols               */
        UINT qbits)                     /* bits of the quick lookup        */
{
    UINT cnt[16], nxt[16];
    UINT i, l, k, q, nq;
    LONG left;
    ULONG code;

    memset(cnt,0,sizeof(cnt));
    for (i=0 ; i < n ; i++) {
        cnt[len[i]&15]++;
    }
    left=1;
    for (l=1 ; l < 16 ; l++) {
        left=left*2-(LONG)cnt[l];
        if (left < 0) {
            return(0);                  /* more codes than room            */
        }
    }
    h->nsym=n;
    h->qbits=qbits;
    h->lim[0]=0;
    h->pos[0]=0;
    k=0;
    for (l=1 ; l < 16 ; l++) {
        h->lim[l]=h->lim[l-1]+((ULONG)cnt[l] << (16-l));
        h->pos[l]=k;
        nxt[l]=k;
        k+=cnt[l];
    }
    for (i=0 ; i < n ; i++) {
        if ((l=len[i]&15) != 0) {
            h->sym[nxt[l]++]=(USHORT)i;
        }
    }
    memset(h->qlen,0,(size_t)1 << qbits);
    for (l=1 ; l <= qbits ; l++) {
        nq=1U << (qbits-l);
        for (i=0 ; i < cnt[l] ; i++) {
            code=h->lim[l-1]+((ULONG)i << (16-l));
            q=(UINT)(code >> (16-qbits));
            for (k=0 ; k < nq ; k++) {
                h->qlen[q+k]=(UCHAR)l;
                h->qsym[q+k]=h->sym[h->pos[l]+i];
            }
        }
    }
    return(1);
}

/*
 * r5dec - decode one symbol, -1 for a bit pattern that is no code
 */
static INT
r5dec(struct r5 *s, const struct r5huf *h)
{
    ULONG bf;
    UINT l, q;

    bf=r5peek(s) >> 16;
    if (bf < h->lim[h->qbits]) {
        q=(UINT)(bf >> (16-h->qbits));
        r5skip(s,h->qlen[q]);
        return(h->qsym[q]);
    }
    for (l=h->qbits+1 ; l < 16 ; l++) {
        if (bf < h->lim[l]) {
            r5skip(s,l);
            return(h->sym[h->pos[l]+(UINT)((bf-h->lim[l-1]) >> (16-l))]);
        }
    }
    return(-1);
}

/*
 * r5tables - read the four Huffman tables at the start of a block
 */
static INT
r5tables(struct r5 *s)
{
    UCHAR bl[R5_BC], ln[R5_ALL];
    struct r5huf pre;
    UINT i, n, tot, v, z;
    INT c;

    for (i=0 ; i < R5_BC ; ) {
        v=(UINT)r5bits(s,4);
        if (v == 15) {
            z=(UINT)r5bits(s,4);
            if (z == 0) {
                bl[i++]=15;
            }
            else {
                for (z+=2 ; z > 0 && i < R5_BC ; z--) {
                    bl[i++]=0;
                }
            }
        }
        else {
            bl[i++]=(UCHAR)v;
        }
    }
    if (!r5mkhuf(&pre,bl,R5_BC,7)) {
        return(0);
    }
    tot=R5_NC+s->ndc+R5_LDC+R5_RC;
    for (i=0 ; i < tot ; ) {
        if ((c=r5dec(s,&pre)) < 0) {
            return(0);
        }
        if (c < 16) {
            ln[i++]=(UCHAR)c;
            continue;
        }
        if (c == 16 || c == 18) {
            n=3+(UINT)r5bits(s,3);
        }
        else {
            n=11+(UINT)r5bits(s,7);
        }
        if (c < 18) {                   /* repeat the length before        */
            if (i == 0) {
                return(0);
            }
            for (v=ln[i-1] ; n > 0 && i < tot ; n--) {
                ln[i++]=(UCHAR)v;
            }
        }
        else {
            for ( ; n > 0 && i < tot ; n--) {
                ln[i++]=0;
            }
        }
    }
    if (!r5mkhuf(&s->main,ln,R5_NC,10)
     || !r5mkhuf(&s->dist,ln+R5_NC,s->ndc,7)
     || !r5mkhuf(&s->low,ln+R5_NC+s->ndc,R5_LDC,7)
     || !r5mkhuf(&s->rlen,ln+R5_NC+s->ndc+R5_LDC,R5_RC,7)) {
        return(0);
    }
    return(1);
}

/* ------------------------------------------------------------------ */

/*
 * r5window - make sure the window holds what this member needs
 */
static INT
r5window(struct r5 *s, INT solid)
{
    ULONG need, want, k, n;
    UCHAR *w;

    if (s->outlen > s->dict-s->hist) {
        need=s->dict;
    }
    else {
        need=s->hist+s->outlen;
    }
    if (need < R5_MINWIN) {
        need=s->dict < R5_MINWIN ? s->dict : R5_MINWIN;
    }
    if (s->win != NULL && s->cap >= need) {
        return(1);
    }
    want=need;
    if (solid && s->cap > 0 && s->cap <= s->dict/2 && want < s->cap*2) {
        want=s->cap*2;                  /* grow in steps, not every member */
    }
    if ((w=(UCHAR *)malloc((size_t)want)) == NULL) {
        return(0);
    }
    if (solid && s->hist > 0) {         /* keep the history, oldest first  */
        k=s->wpos >= s->hist ? s->wpos-s->hist : s->wpos+s->cap-s->hist;
        n=s->cap-k;
        if (n >= s->hist) {
            memcpy(w,s->win+(size_t)k,(size_t)s->hist);
        }
        else {
            memcpy(w,s->win+(size_t)k,(size_t)n);
            memcpy(w+(size_t)n,s->win,(size_t)(s->hist-n));
        }
    }
    free(s->win);
    s->win=w;
    s->cap=want;
    if (!solid) {
        s->hist=0;
    }
    s->wpos=s->hist;
    return(1);
}

/*
 * r5copy - copy len bytes from dist bytes back
 */
static INT
r5copy(struct r5 *s, ULONG len, ULONG dist)
{
    ULONG src, w, i;
    UCHAR *d, *p;

    if (dist == 0 || dist > s->hist || len > s->outlen-s->op) {
        return(0);
    }
    w=s->wpos;
    src=w >= dist ? w-dist : w+s->cap-dist;
    if (src+len <= s->cap && w+len <= s->cap) {
        d=s->win+(size_t)w;
        p=s->win+(size_t)src;
        if (src < w && dist < len) {    /* overlaps itself: byte by byte   */
            for (i=0 ; i < len ; i++) {
                d[i]=p[i];
            }
        }
        else {
            memmove(d,p,(size_t)len);
        }
        memcpy(s->out+(size_t)s->op,d,(size_t)len);
        w+=len;
        if (w == s->cap) {
            w=0;
        }
    }
    else {
        for (i=0 ; i < len ; i++) {
            s->win[(size_t)w]=s->win[(size_t)src];
            s->out[(size_t)(s->op+i)]=s->win[(size_t)w];
            if (++w == s->cap) {
                w=0;
            }
            if (++src == s->cap) {
                src=0;
            }
        }
    }
    s->wpos=w;
    s->op+=len;
    s->hist=len > s->cap-s->hist ? s->cap : s->hist+len;
    return(1);
}

static ULONG
get32(const UCHAR *p)
{
    return((ULONG)p[0] | ((ULONG)p[1] << 8) | ((ULONG)p[2] << 16)
          | ((ULONG)p[3] << 24));
}

static VOID
put32(UCHAR *p, ULONG v)
{
    p[0]=(UCHAR)v;
    p[1]=(UCHAR)(v >> 8);
    p[2]=(UCHAR)(v >> 16);
    p[3]=(UCHAR)(v >> 24);
}

/*
 * r5filter - run a filter whose bytes are all decoded
 */
static INT
r5filter(struct r5 *s, const struct r5flt *f)
{
    UCHAR *p=s->out+(size_t)f->start;
    ULONG i, k, back, a, off;
    UINT c;
    UCHAR prev;

    switch (f->type) {
    case F_DELTA:                       /* channels stored one after other */
        back=s->op-f->start;            /* the unfiltered bytes: window    */
        if (back > s->hist) {
            return(0);
        }
        k=s->wpos >= back ? s->wpos-back : s->wpos+s->cap-back;
        for (c=0 ; c < f->chan ; c++) {
            prev=0;
            for (i=c ; i < f->len ; i+=f->chan) {
                prev=(UCHAR)(prev-s->win[(size_t)k]);
                p[(size_t)i]=prev;
                if (++k == s->cap) {
                    k=0;
                }
            }
        }
        break;
    case F_E8:
    case F_E8E9:                        /* x86 CALL (and JMP) targets      */
        for (i=0 ; i+4 < f->len ; ) {
            c=p[(size_t)i++];
            if (c == 0xE8 || (c == 0xE9 && f->type == F_E8E9)) {
                off=M32(f->start+i)&0xFFFFFFUL;
                a=get32(p+(size_t)i);
                if (a&0x80000000UL) {
                    if ((M32(a+off)&0x80000000UL) == 0) {
                        put32(p+(size_t)i,M32(a+0x1000000UL));
                    }
                }
                else if (a < 0x1000000UL) {
                    put32(p+(size_t)i,M32(a-off));
                }
                i+=4;
            }
        }
        break;
    case F_ARM:                         /* ARM BL targets                  */
        for (i=0 ; i+3 < f->len ; i+=4) {
            if (p[(size_t)(i+3)] == 0xEB) {
                a=get32(p+(size_t)i)&0xFFFFFFUL;
                a=M32(a-(M32(f->start+i) >> 2));
                put32(p+(size_t)i,(a&0xFFFFFFUL)|0xEB000000UL);
            }
        }
        break;
    default:
        return(0);
    }
    return(1);
}

/*
 * r5ready - run the filters whose bytes are all there
 */
static INT
r5ready(struct r5 *s)
{
    struct r5flt *f;

    while (s->fcnt > 0) {
        f=&s->flt[s->fhead];
        if (s->op < f->start+f->len) {
            s->fnext=f->start+f->len;
            return(1);
        }
        if (!r5filter(s,f)) {
            return(0);
        }
        s->fhead=(s->fhead+1)%R5_MAXFLT;
        s->fcnt--;
    }
    s->fnext=R5_NOFLT;
    return(1);
}

/*
 * r5fnum - a filter number: 2 bits of byte count, then the bytes
 */
static ULONG
r5fnum(struct r5 *s)
{
    UINT n, i;
    ULONG v=0;

    n=(UINT)r5bits(s,2)+1;
    for (i=0 ; i < n ; i++) {
        v|=r5bits(s,8) << (8*i);
    }
    return(M32(v));
}

/*
 * r5newflt - read a filter declaration
 */
static INT
r5newflt(struct r5 *s)
{
    struct r5flt *f;
    ULONG start, len;
    UINT type, chan=0;

    start=r5fnum(s);
    len=r5fnum(s);
    type=(UINT)r5bits(s,3);
    if (type == F_DELTA) {
        chan=(UINT)r5bits(s,5)+1;
    }
    if (type > F_ARM || len < 4 || len > R5_MAXFLEN
     || start > s->outlen-s->op || len > s->outlen-s->op-start
     || s->op+start < s->fend || s->fcnt >= R5_MAXFLT) {
        return(0);
    }
    f=&s->flt[(s->fhead+s->fcnt)%R5_MAXFLT];
    f->start=s->op+start;
    f->len=len;
    f->type=type;
    f->chan=chan;
    s->fend=f->start+len;
    if (s->fcnt++ == 0) {
        s->fnext=s->fend;
    }
    return(1);
}

/*
 * r5len - a match length from its length code
 */
static ULONG
r5len(struct r5 *s, UINT c)
{
    UINT lb;

    if (c < 8) {
        return(2+c);
    }
    lb=c/4-1;
    return(2+((ULONG)(4|(c&3)) << lb)+r5bits(s,lb));
}

/*
 * r5block - decode the commands of one block up to bit end (counted from
 *           the block start bs)
 */
static INT
r5block(struct r5 *s, ULONG bs, ULONG end)
{
    ULONG rel, len, dist;
    INT c, d;
    UINT db, i;

    for (;;) {
        rel=(s->ip-bs)*8+s->ib;
        if (rel >= end) {
            return(rel == end);
        }
        if ((c=r5dec(s,&s->main)) < 0) {
            return(0);
        }
        if (c < 256) {                  /* literal                         */
            if (s->op >= s->outlen) {
                return(0);
            }
            s->win[(size_t)s->wpos]=(UCHAR)c;
            s->out[(size_t)s->op++]=(UCHAR)c;
            if (++s->wpos == s->cap) {
                s->wpos=0;
            }
            if (s->hist < s->cap) {
                s->hist++;
            }
        }
        else if (c >= 262) {            /* new match                       */
            len=r5len(s,(UINT)(c-262));
            if ((d=r5dec(s,&s->dist)) < 0) {
                return(0);
            }
            if (d < 4) {
                dist=1+(ULONG)d;
            }
            else {
                db=(UINT)d/2-1;
                if (db >= 30) {         /* beyond any window we hold       */
                    return(0);
                }
                dist=1+((ULONG)(2|(d&1)) << db);
                if (db >= 4) {
                    dist+=r5bits(s,db-4) << 4;
                    if ((d=r5dec(s,&s->low)) < 0) {
                        return(0);
                    }
                    dist+=(ULONG)d;
                }
                else {
                    dist+=r5bits(s,db);
                }
            }
            if (dist > 0x100UL) {
                len++;
                if (dist > 0x2000UL) {
                    len++;
                    if (dist > 0x40000UL) {
                        len++;
                    }
                }
            }
            s->rep[3]=s->rep[2];
            s->rep[2]=s->rep[1];
            s->rep[1]=s->rep[0];
            s->rep[0]=dist;
            s->lastlen=len;
            if (!r5copy(s,len,dist)) {
                return(0);
            }
        }
        else if (c == 256) {            /* filter                          */
            if (!r5newflt(s)) {
                return(0);
            }
        }
        else if (c == 257) {            /* last length, last distance      */
            if (s->lastlen != 0 && !r5copy(s,s->lastlen,s->rep[0])) {
                return(0);
            }
        }
        else {                          /* one of the last four distances  */
            i=(UINT)(c-258);
            dist=s->rep[i];
            for ( ; i > 0 ; i--) {
                s->rep[i]=s->rep[i-1];
            }
            s->rep[0]=dist;
            if ((d=r5dec(s,&s->rlen)) < 0) {
                return(0);
            }
            len=r5len(s,(UINT)d);
            s->lastlen=len;
            if (!r5copy(s,len,dist)) {
                return(0);
            }
        }
        if (s->op >= s->fnext && !r5ready(s)) {
            return(0);
        }
    }
}

/*
 * r5member - decode all the blocks of one member
 */
static INT
r5member(struct r5 *s)
{
    ULONG bp=0, size, bs, end;
    UINT fl, nb, i, ck;

    while (bp < s->inlen) {
        fl=s->in[(size_t)bp];
        nb=((fl >> 3)&3)+1;
        if (nb > 3 || s->inlen-bp < 2+nb) {
            return(0);
        }
        size=0;
        for (i=0 ; i < nb ; i++) {
            size|=(ULONG)s->in[(size_t)(bp+2+i)] << (8*i);
        }
        ck=0x5A^fl^(UINT)(size&0xFF)^(UINT)((size >> 8)&0xFF)
          ^(UINT)((size >> 16)&0xFF);
        bs=bp+2+nb;
        if ((ck&0xFF) != s->in[(size_t)(bp+1)] || size == 0
         || size > s->inlen-bs) {
            return(0);
        }
        end=(size-1)*8+(fl&7)+1;
        s->ip=bs;
        s->ib=0;
        if (fl&0x80) {
            if (!r5tables(s) || (s->ip-bs)*8+s->ib > end) {
                s->tabok=0;
                return(0);
            }
            s->tabok=1;
        }
        else if (!s->tabok) {
            return(0);
        }
        if (!r5block(s,bs,end)) {
            return(0);
        }
        bp=bs+size;
        if (fl&0x40) {                  /* last block of the member        */
            break;
        }
    }
    return(s->fcnt == 0 && s->op == s->outlen);
}

/* ------------------------------------------------------------------ */

VOID *
dbsRar50New(ULONG dictbytes, ULONG maxwin)
{
    struct r5 *s;

    if (dictbytes == 0 || dictbytes > maxwin || dictbytes > R5_MAXDICT) {
        return(NULL);
    }
    if ((s=(struct r5 *)calloc(1,sizeof(struct r5))) == NULL) {
        return(NULL);
    }
    s->dict=dictbytes;
    s->ndc=R5_DC;
    s->broken=1;                        /* nothing to continue from yet    */
    return(s);
}

INT
dbsRar50Run(VOID *st, const UCHAR *in, ULONG inlen,
            UCHAR *out, ULONG outlen, INT solid)
{
    struct r5 *s=(struct r5 *)st;
    INT ok;

    if (s == NULL || (in == NULL && inlen > 0)
     || (out == NULL && outlen > 0)) {
        return(0);
    }
    if (!solid) {
        s->hist=0;
        s->wpos=0;
        s->tabok=0;
        s->lastlen=0;
        memset(s->rep,0,sizeof(s->rep));
    }
    else if (s->broken) {
        return(0);
    }
    s->in=in;
    s->inlen=inlen;
    s->out=out;
    s->outlen=outlen;
    s->op=0;
    s->fhead=0;
    s->fcnt=0;
    s->fend=0;
    s->fnext=R5_NOFLT;
    s->broken=1;
    if (!r5window(s,solid)) {
        return(0);
    }
    ok=r5member(s);
    s->broken=!ok;
    return(ok);
}

VOID
dbsRar50Free(VOID *st)
{
    struct r5 *s=(struct r5 *)st;

    if (s != NULL) {
        free(s->win);
        free(s);
    }
}
