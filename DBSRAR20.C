/*****************************************************************************
 *                                                                          *
 *   DBSMail - FidoNet mailer / tosser for Worldgroup               v2.10d  *
 *                                                                          *
 *   DBSRAR20.C - RAR 2.x (unpack version 20 and 26) decoder                *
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

/* A stream is a series of blocks.  Each starts with a table description and
   is either text (literals and matches, three Huffman codes) or sound (one
   code per channel, each byte predicted from the last ones).  Bits are read
   from the top of each byte.
*/

#include <stdlib.h>
#include <string.h>

#include "DBSTYPES.H"
#include "DBSRAR.H"

#define NC     298                      /* literals, repeats, lengths      */
#define DC     48                       /* distance slots                  */
#define RC     28                       /* lengths after a repeat          */
#define BC     19                       /* codes for the code lengths      */
#define MC     257                      /* a sound byte, or end of block   */
#define MAXCH  4
#define WSIZE  0x400000UL               /* the window: the largest we take */
#define MAXLEN 15

struct huff {                           /* one canonical code              */
    UINT limit[MAXLEN+2];               /* last code of each length, + 1   */
    UINT first[MAXLEN+2];               /* index of the first symbol       */
    UINT start[MAXLEN+2];               /* first code of each length       */
    USHORT sym[NC];
    INT ok;
};

struct audio {                          /* what one sound channel learns   */
    INT k[5];
    INT d1, d2, d3, d4;
    INT lastdelta;
    ULONG dif[11];
    ULONG count;
    INT lastchar;
};

struct rar20 {
    UCHAR *win;
    ULONG wsize;                        /* a power of two                  */
    ULONG wpos;
    ULONG written;                      /* bytes ever put in the window    */
    ULONG olddist[4];
    UINT oldptr;
    ULONG lastdist;
    UINT lastlen;
    UCHAR oldtab[MC*MAXCH];             /* code lengths of the last block  */
    INT tabread;                        /* a table description was read    */
    INT audio;                          /* the block being read is sound   */
    INT channels, chan;
    INT chdelta;
    struct audio av[MAXCH];
    struct huff lit, dist, rep, snd[MAXCH], bits;
    /* the input */
    const UCHAR *in;
    ULONG inlen, inpos;
    UINT bitbuf;                        /* the next bits, left justified   */
    INT bitcnt;
    INT over;                           /* tried to read past the end      */
};

static const UCHAR lbits[28]={
    0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5
};
static const USHORT ldec[28]={
    0,1,2,3,4,5,6,7,8,10,12,14,16,20,24,28,32,40,48,56,64,80,96,112,128,
    160,192,224
};
static const UCHAR dbits[48]={
    0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13,
    14,14,15,15,16,16,16,16,16,16,16,16,16,16,16,16,16,16
};
static const ULONG ddec[48]={
    0,1,2,3,4,6,8,12,16,24,32,48,64,96,128,192,256,384,512,768,1024,1536,
    2048,3072,4096,6144,8192,12288,16384,24576,32768UL,49152UL,65536UL,
    98304UL,131072UL,196608UL,262144UL,327680UL,393216UL,458752UL,524288UL,
    589824UL,655360UL,720896UL,786432UL,851968UL,917504UL,983040UL
};
static const UCHAR sbits[8]={2,2,3,4,5,6,6,6};
static const UCHAR sdec[8]={0,4,8,16,32,64,128,192};

/*--- bits ----------------------------------------------------------------*/

static VOID
fill(struct rar20 *r)                   /* keep at least 24 bits           */
{
    while (r->bitcnt <= 24) {
        UINT b=0;

        if (r->inpos < r->inlen) {
            b=r->in[r->inpos];
        }
        else if (r->inpos > r->inlen+8UL) {
            r->over=1;                  /* well past the end: damaged      */
        }
        r->inpos++;
        r->bitbuf|=b << (24-r->bitcnt);
        r->bitcnt+=8;
    }
}

static UINT
peek(struct rar20 *r, INT n)            /* the next n bits, 1 to 16        */
{
    fill(r);
    return((UINT)(r->bitbuf >> (32-n)));
}

static VOID
skip(struct rar20 *r, INT n)
{
    r->bitbuf<<=n;
    r->bitcnt-=n;
}

static UINT
take(struct rar20 *r, INT n)
{
    UINT v=peek(r,n);

    skip(r,n);
    return(v);
}

/*--- Huffman codes -------------------------------------------------------*/

static VOID
make(struct huff *h, const UCHAR *len, INT n)
{
    UINT count[MAXLEN+2];
    UINT code, idx;
    INT i, l;
    USHORT order[NC];

    memset(count,0,sizeof(count));
    for (i=0 ; i < n ; i++) {
        count[len[i]]++;
    }
    count[0]=0;
    code=0;
    idx=0;
    h->ok=1;
    for (l=1 ; l <= MAXLEN ; l++) {
        h->start[l]=code;
        h->first[l]=idx;
        code+=count[l];
        idx+=count[l];
        if (code > (1U << l)) {         /* more codes than the length holds*/
            h->ok=0;
        }
        h->limit[l]=code;
        code<<=1;
    }
    idx=0;
    for (l=1 ; l <= MAXLEN ; l++) {     /* symbols by length, then by value*/
        for (i=0 ; i < n ; i++) {
            if (len[i] == l) {
                order[idx++]=(USHORT)i;
            }
        }
    }
    memcpy(h->sym,order,idx*sizeof(USHORT));
}

static INT
decode(struct rar20 *r, const struct huff *h)  /* a symbol, or -1          */
{
    UINT v=peek(r,MAXLEN);
    INT l;

    if (!h->ok) {
        return(-1);
    }
    for (l=1 ; l <= MAXLEN ; l++) {
        UINT c=v >> (MAXLEN-l);

        if (c < h->limit[l]) {
            UINT i;

            if (c < h->start[l]) {
                return(-1);
            }
            i=h->first[l]+(c-h->start[l]);
            skip(r,l);
            return((INT)h->sym[i]);
        }
    }
    return(-1);
}

/*--- block tables ---------------------------------------------------------*/

static INT
tables(struct rar20 *r)
{
    UCHAR bl[BC], tab[MC*MAXCH];
    INT n, i, size;
    UINT w;

    w=peek(r,16);
    r->audio=(w & 0x8000U) != 0;
    if (!(w & 0x4000U)) {
        memset(r->oldtab,0,sizeof(r->oldtab));
    }
    skip(r,2);
    if (r->audio) {
        r->channels=(INT)((w >> 12) & 3)+1;
        if (r->chan >= r->channels) {
            r->chan=0;
        }
        skip(r,2);
        size=MC*r->channels;
    }
    else {
        size=NC+DC+RC;
    }
    for (i=0 ; i < BC ; i++) {
        bl[i]=(UCHAR)take(r,4);
    }
    make(&r->bits,bl,BC);
    i=0;
    while (i < size) {
        n=decode(r,&r->bits);
        if (n < 0 || r->over) {
            return(0);
        }
        if (n < 16) {
            tab[i]=(UCHAR)((n+r->oldtab[i]) & 15);
            i++;
        }
        else {
            INT rep, val=0;

            if (n == 16) {
                if (i == 0) {
                    return(0);
                }
                rep=(INT)take(r,2)+3;
                val=tab[i-1];
            }
            else if (n == 17) {
                rep=(INT)take(r,3)+3;
            }
            else {
                rep=(INT)take(r,7)+11;
            }
            while (rep-- > 0 && i < size) {
                tab[i++]=(UCHAR)val;
            }
        }
    }
    if (r->over) {
        return(0);
    }
    if (r->audio) {
        for (i=0 ; i < r->channels ; i++) {
            make(&r->snd[i],tab+i*MC,MC);
        }
    }
    else {
        make(&r->lit,tab,NC);
        make(&r->dist,tab+NC,DC);
        make(&r->rep,tab+NC+DC,RC);
    }
    memcpy(r->oldtab,tab,size);
    r->tabread=1;
    return(1);
}

/*--- sound ----------------------------------------------------------------*/

static INT
absv(INT v)
{
    return(v < 0 ? -v : v);
}

static UCHAR
predict(struct rar20 *r, INT delta)     /* one sound byte                  */
{
    struct audio *v=&r->av[r->chan];
    INT pch, d, ch, i, best;
    ULONG min;

    v->count++;
    v->d4=v->d3;
    v->d3=v->d2;
    v->d2=v->lastdelta-v->d1;
    v->d1=v->lastdelta;
    pch=8*v->lastchar+v->k[0]*v->d1+v->k[1]*v->d2+v->k[2]*v->d3
        +v->k[3]*v->d4+v->k[4]*r->chdelta;
    pch=(pch >> 3) & 0xFF;
    ch=(pch-delta) & 0xFF;
    d=(INT)(signed char)delta*8;
    v->dif[0]+=absv(d);
    v->dif[1]+=absv(d-v->d1);
    v->dif[2]+=absv(d+v->d1);
    v->dif[3]+=absv(d-v->d2);
    v->dif[4]+=absv(d+v->d2);
    v->dif[5]+=absv(d-v->d3);
    v->dif[6]+=absv(d+v->d3);
    v->dif[7]+=absv(d-v->d4);
    v->dif[8]+=absv(d+v->d4);
    v->dif[9]+=absv(d-r->chdelta);
    v->dif[10]+=absv(d+r->chdelta);
    r->chdelta=v->lastdelta=(INT)(signed char)(ch-v->lastchar);
    v->lastchar=ch;
    if ((v->count & 0x1F) == 0) {
        min=v->dif[0];
        best=0;
        v->dif[0]=0;
        for (i=1 ; i < 11 ; i++) {
            if (v->dif[i] < min) {
                min=v->dif[i];
                best=i;
            }
            v->dif[i]=0;
        }
        if (best > 0) {
            INT *k=&v->k[(best-1) >> 1];

            if (best & 1) {
                if (*k >= -16) {
                    (*k)--;
                }
            }
            else if (*k < 16) {
                (*k)++;
            }
        }
    }
    return((UCHAR)ch);
}

/*--- the stream -----------------------------------------------------------*/

static INT
copy(struct rar20 *r, UINT len, ULONG dist, UCHAR **out, ULONG *left)
{
    ULONG from;

    if (dist == 0 || dist > r->written || dist > r->wsize || len > *left) {
        return(0);
    }
    r->olddist[r->oldptr++ & 3]=dist;
    r->lastdist=dist;
    r->lastlen=len;
    from=(r->wpos-dist) & (r->wsize-1);
    *left-=len;
    while (len-- > 0) {
        UCHAR c=r->win[from];

        r->win[r->wpos]=c;
        *(*out)++=c;
        from=(from+1) & (r->wsize-1);
        r->wpos=(r->wpos+1) & (r->wsize-1);
        r->written++;
    }
    return(1);
}

static VOID
put(struct rar20 *r, UCHAR c, UCHAR **out, ULONG *left)
{
    r->win[r->wpos]=c;
    r->wpos=(r->wpos+1) & (r->wsize-1);
    r->written++;
    *(*out)++=c;
    (*left)--;
}

VOID *
dbsRar20New(ULONG maxwin)
{
    struct rar20 *r;

    if (maxwin < WSIZE) {
        return(NULL);
    }
    if ((r=(struct rar20 *)calloc(1,sizeof(struct rar20))) == NULL) {
        return(NULL);
    }
    if ((r->win=(UCHAR *)calloc(1,WSIZE)) == NULL) {
        free(r);
        return(NULL);
    }
    r->wsize=WSIZE;
    return(r);
}

INT
dbsRar20Run(VOID *st, const UCHAR *in, ULONG inlen, UCHAR *out, ULONG outlen,
            INT solid)
{
    struct rar20 *r=(struct rar20 *)st;
    ULONG left=outlen;
    INT n;

    if (!solid) {
        UCHAR *win=r->win;

        memset(r,0,sizeof(*r));
        r->win=win;
        r->wsize=WSIZE;
        r->channels=1;
    }
    r->in=in;
    r->inlen=inlen;
    r->inpos=0;
    r->bitbuf=0;
    r->bitcnt=0;
    r->over=0;
    if (outlen == 0) {
        return(1);
    }
    if (!r->tabread && !tables(r)) {    /* a solid member goes straight on */
        return(0);
    }
    while (left > 0) {
        if (r->over) {
            return(0);
        }
        if (r->audio) {
            n=decode(r,&r->snd[r->chan]);
            if (n < 0) {
                return(0);
            }
            if (n == 256) {
                if (!tables(r)) {
                    return(0);
                }
                continue;
            }
            put(r,predict(r,n),&out,&left);
            if (++r->chan == r->channels) {
                r->chan=0;
            }
            continue;
        }
        n=decode(r,&r->lit);
        if (n < 0) {
            return(0);
        }
        if (n < 256) {
            put(r,(UCHAR)n,&out,&left);
        }
        else if (n > 269) {
            INT s=n-270, d;
            UINT len;
            ULONG dist;

            len=ldec[s]+3U;
            if (lbits[s] > 0) {
                len+=take(r,lbits[s]);
            }
            if ((d=decode(r,&r->dist)) < 0) {
                return(0);
            }
            dist=ddec[d]+1;
            if (dbits[d] > 0) {
                dist+=take(r,dbits[d]);
            }
            if (dist >= 0x2000UL) {
                len++;
                if (dist >= 0x40000UL) {
                    len++;
                }
            }
            if (!copy(r,len,dist,&out,&left)) {
                return(0);
            }
        }
        else if (n == 269) {
            if (!tables(r)) {
                return(0);
            }
        }
        else if (n == 256) {
            if (!copy(r,r->lastlen,r->lastdist,&out,&left)) {
                return(0);
            }
        }
        else if (n <= 260) {
            ULONG dist=r->olddist[(r->oldptr-(UINT)(n-256)) & 3];
            UINT len;

            if ((n=decode(r,&r->rep)) < 0) {
                return(0);
            }
            len=ldec[n]+2U;
            if (lbits[n] > 0) {
                len+=take(r,lbits[n]);
            }
            if (dist >= 0x101UL) {
                len++;
                if (dist >= 0x2000UL) {
                    len++;
                    if (dist >= 0x40000UL) {
                        len++;
                    }
                }
            }
            if (!copy(r,len,dist,&out,&left)) {
                return(0);
            }
        }
        else {
            ULONG dist;

            n-=261;
            dist=sdec[n]+1UL;
            if (sbits[n] > 0) {
                dist+=take(r,sbits[n]);
            }
            if (!copy(r,2,dist,&out,&left)) {
                return(0);
            }
        }
    }
    return(!r->over);
}

VOID
dbsRar20Free(VOID *st)
{
    struct rar20 *r=(struct rar20 *)st;

    if (r != NULL) {
        free(r->win);
        free(r);
    }
}
