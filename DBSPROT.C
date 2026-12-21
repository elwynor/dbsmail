/****************************************************************************
 *                                                                          *
 *   DBSMail - FidoNet mailer / tosser for Worldgroup               v2.10d  *
 *                                                                          *
 *   DBSPROT.C - session protocols: EMSI, XMODEM family, YooHoo, BinkP      *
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

#include <stdio.h>
#include <string.h>
#include <ctype.h>
#include <stdlib.h>
#include "DBSTOSS.H"
#include "DBSPROT.H"
#include "DBSCRT.H"

/*--- the EMSI handshake (FSC-0056) ---------------------------------------*/

/* The caller sends its data first, the answering system replies with its
   own.  The caller of these routines supplies bytes and time, and sends
   whatever is left in "out" (a string; EMSI is text only).
*/

#define INQ  "**EMSI_INQC816\r"
#define REQ  "**EMSI_REQA77E\r"
#define EMSIACK  "**EMSI_ACKA490\r"
#define EMSINAK  "**EMSI_NAKEEC3\r"

#define RETRY_SECS 10

static VOID
say(CHAR *out, const CHAR *s)
{
    UINT n=(UINT)strlen(out);

    if (n+strlen(s) < EMSI_OUT) {
        DBSSTRCPY(out+n,EMSI_OUT-n,s);
    }
}

/*
 * add - one field, escaped for EMSI
 */
static UINT
add(CHAR *out,      /* output buffer */
    UINT size,      /* its size */
    UINT len,       /* bytes used so far */
    CHAR open,      /* { or [ to open the field */
    const CHAR *s)  /* text to add */
{
    CHAR close=open == '{' ? '}' : ']';
    static const CHAR *hex="0123456789ABCDEF";
    UCHAR c;

    if (len+1 < size) {
        out[len++]=open;
    }
    while ((c=(UCHAR)*s++) != '\0' && len+4 < size) {
        if (c == '\\') {
            out[len++]='\\';
            out[len++]='\\';
        }
        else if (c < ' ' || c > '~') {
            out[len++]='\\';
            out[len++]=hex[c >> 4];
            out[len++]=hex[c&15];
        }
        else {
            out[len++]=(CHAR)c;
            if (c == '}' || c == ']') {
                out[len++]=(CHAR)c;
            }
        }
    }
    if (len+1 < size) {
        out[len++]=close;
    }
    out[len]='\0';
    return(len);
}


/*
 * dbsEmsiDat - "**EMSI_DAT...", 0 = no room
 */
UINT
dbsEmsiDat(const struct emsiinfo *i,  /* our details */
           CHAR *out,                 /* where the packet goes */
           UINT size)                 /* its size */
{
    CHAR ident[260];
    UINT len, data, n;

    if (size < 600) {
        return(0);
    }
    DBSSTRCPY(out,15,"**EMSI_DAT0000");
    len=data=14;
    len=add(out,size-8,len,'{',"EMSI");
    len=add(out,size-8,len,'{',i->addresses);
    len=add(out,size-8,len,'{',i->password);
    len=add(out,size-8,len,'{',i->link);
    len=add(out,size-8,len,'{',i->compat);
    len=add(out,size-8,len,'{',"00");   /* no registered product code      */
    len=add(out,size-8,len,'{',i->mailer);
    len=add(out,size-8,len,'{',i->version);
    len=add(out,size-8,len,'{',"");
    len=add(out,size-8,len,'{',"IDENT");
    n=add(ident,sizeof(ident),0,'[',i->system);
    n=add(ident,sizeof(ident),n,'[',i->location);
    n=add(ident,sizeof(ident),n,'[',i->sysop);
    if (i->baud[0] != '\0') {
        n=add(ident,sizeof(ident),n,'[',i->phone[0] ? i->phone
                                          : "-Unpublished-");
        n=add(ident,sizeof(ident),n,'[',i->baud);
        n=add(ident,sizeof(ident),n,'[',i->flags);
    }
    if (len+n+10 >= size) {
        return(0);
    }
    out[len++]='{';
    memcpy(out+len,ident,n);
    len+=n;
    out[len++]='}';
    out[len]='\0';
    sprintf(ident,"%04X",len-data);
    memcpy(out+10,ident,4);
    dbsprintf(out+len,6,"%04X\r",dbscrc16(out+2,len-2));
    return(len+5);
}

static INT
hexdigit(INT c)
{
    return(c >= '0' && c <= '9' ? c-'0'
        : c >= 'A' && c <= 'F' ? c-'A'+10
        : c >= 'a' && c <= 'f' ? c-'a'+10 : -1);
}

static LONG
hex4(const CHAR *p)
{
    LONG v=0;
    INT i, d;

    for (i=0 ; i < 4 ; i++) {
        if ((d=hexdigit((UCHAR)p[i])) < 0) {
            return(-1);
        }
        v=v*16+d;
    }
    return(v);
}

/*
 * take - next field, NULL if none
 */
static const CHAR *
take(const CHAR *p,    /* start of the field */
     const CHAR *end,  /* end of the data */
     CHAR open,        /* { or [ that opens the field */
     CHAR *dst,        /* where the text goes */
     UINT size)        /* its size */
{
    CHAR close=open == '{' ? '}' : ']';
    UINT n=0;
    INT c;

    if (p == NULL || p >= end || *p != open) {
        return(NULL);
    }
    for (p++ ; p < end ; p++) {
        c=(UCHAR)*p;
        if ((c == '}' || c == ']') && p+1 < end && p[1] == c) {
            p++;                        /* a doubled bracket is just one   */
        }
        else if (c == close) {
            if (size != 0) {
                dst[n]='\0';
            }
            return(p+1);
        }
        else if (c == '\\' && p+1 < end) {
            if (p[1] == '\\') {
                p++;
            }
            else if (p+2 < end && hexdigit((UCHAR)p[1]) >= 0
                 && hexdigit((UCHAR)p[2]) >= 0) {
                c=hexdigit((UCHAR)p[1])*16
                 +hexdigit((UCHAR)p[2]);
                p+=2;
            }
        }
        if (n+1 < size) {
            dst[n++]=(CHAR)c;
        }
    }
    return(NULL);
}


/*
 * dbsEmsiParse - s starts "EMSI_DAT"
 */
INT
dbsEmsiParse(const CHAR *s, struct emsiinfo *i)
{
    static CHAR ident[260];
    CHAR skip[8];
    const CHAR *p, *end, *q;
    LONG len, crc;

    if (strlen(s) < 16 || strncmp(s,"EMSI_DAT",8) != 0
     || (len=hex4(s+8)) < 0 || len+16 > (LONG)strlen(s)
     || (crc=hex4(s+12+(UINT)len)) < 0
     || (LONG)dbscrc16(s,(UINT)len+12) != crc) {
        return(0);
    }
    p=s+12;
    end=p+(UINT)len;
    memset(i,0,sizeof(*i));
    p=take(p,end,'{',skip,sizeof(skip));
    if (p == NULL || strcmp(skip,"EMSI") != 0) {
        return(0);
    }
    p=take(p,end,'{',i->addresses,sizeof(i->addresses));
    p=take(p,end,'{',i->password,sizeof(i->password));
    p=take(p,end,'{',i->link,sizeof(i->link));
    p=take(p,end,'{',i->compat,sizeof(i->compat));
    if (p == NULL) {
        return(0);
    }
    p=take(p,end,'{',skip,0);           /* product code                    */
    p=take(p,end,'{',i->mailer,sizeof(i->mailer));
    p=take(p,end,'{',i->version,sizeof(i->version));
    p=take(p,end,'{',skip,0);           /* serial number                   */
    while (p != NULL && (p=take(p,end,'{',skip,sizeof(skip))) != NULL) {
        if (strcmp(skip,"IDENT") == 0) {
            if (p < end && *p == '{') {
                q=p+1;
                q=take(q,end,'[',i->system,sizeof(i->system));
                q=take(q,end,'[',i->location,sizeof(i->location));
                take(q,end,'[',i->sysop,sizeof(i->sysop));
            }
            break;
        }
        p=take(p,end,'{',ident,0);      /* some other extra field          */
    }
    return(1);
}

static VOID
sendours(struct emsi *e, CHAR *out)
{
    static CHAR dat[EMSI_LINE];

    if (dbsEmsiDat(e->us,dat,sizeof(dat)) == 0) {
        e->state=EMSI_FAILED;
        return;
    }
    say(out,dat);
}

static VOID
finish(struct emsi *e)
{
    if (e->sent && e->got) {
        e->state=EMSI_DONE;
    }
}

static VOID
retry(struct emsi *e, CHAR *out)
{
    e->waited=0;
    if (++e->tries >= EMSI_TRIES) {
        e->state=EMSI_FAILED;
        return;
    }
    if (e->calling) {
        if (!e->sent) {
            sendours(e,out);
        }
    }
    else if (!e->got) {
        say(out,REQ);
    }
    else if (!e->sent) {
        sendours(e,out);
    }
}

static VOID
packet(struct emsi *e, const CHAR *s, CHAR *out)
{
    if (strncmp(s,"EMSI_DAT",8) == 0) {
        if (!dbsEmsiParse(s,&e->them)) {
            e->waited=0;
            if (++e->tries >= EMSI_TRIES) {
                e->state=EMSI_FAILED;
            }
            else {
                say(out,EMSINAK);
            }
            return;
        }
        say(out,EMSIACK);
        say(out,EMSIACK);
        e->waited=0;
        if (!e->got) {
            e->got=1;
            e->tries=0;
            if (!e->calling) {
                sendours(e,out);
            }
        }
        finish(e);
    }
    else if (strncmp(s,"EMSI_REQA77E",12) == 0) {
        /* Repeats arrive close together, so answer the first at once and
             a later one only after a pause.  The original DBSMail uses the
             first line to wake up and asks again.                         */
        if (e->calling && !e->sent && (!e->dated || e->waited >= 1)) {
            if (e->dated && ++e->tries >= EMSI_TRIES) {
                e->state=EMSI_FAILED;
                return;
            }
            e->dated=1;
            e->waited=0;
            sendours(e,out);
        }
    }
    else if (strncmp(s,"EMSI_ACKA490",12) == 0) {
        if ((e->calling || e->got) && !e->sent) {
            e->sent=1;
            e->tries=0;
            e->waited=0;
            finish(e);
        }
    }
    else if (strncmp(s,"EMSI_NAKEEC3",12) == 0) {
        if (!e->sent) {
            retry(e,out);
        }
    }
}

VOID
dbsEmsiStart(struct emsi *e,             /* handshake state */
             INT calling,                /* TRUE if we placed the call */
             const struct emsiinfo *us,  /* our details */
             CHAR *out)                  /* text to send */
{
    memset(e,0,sizeof(*e));
    e->calling=calling;
    e->us=us;
    out[0]='\0';
    say(out,calling ? INQ : REQ);
    if (calling) {
        say(out,INQ);
    }
}

VOID
dbsEmsiInput(struct emsi *e,  /* handshake state */
             const CHAR *p,   /* received data */
             UINT n,          /* its length */
             CHAR *out)       /* text to send */
{
    static CHAR seen[EMSI_LINE];
    CHAR *q;

    out[0]='\0';
    for ( ; n > 0 && e->state == EMSI_RUNNING ; n--, p++) {
        if (*p != '\r' && *p != '\n') {
            if (e->len >= EMSI_LINE-1) {
                e->len=0;               /* rubbish; start over             */
            }
            if (*p != '\0') {
                e->line[e->len++]=*p;
            }
            continue;
        }
        e->line[e->len]='\0';
        e->len=0;
        if ((q=strstr(e->line,"**EMSI_")) != NULL) {
            strcpy(seen,q+2);
            packet(e,seen,out);
        }
    }
}

VOID
dbsEmsiTick(struct emsi *e, INT seconds, CHAR *out)
{
    out[0]='\0';
    if (e->state != EMSI_RUNNING) {
        return;
    }
    if ((e->waited+=seconds) >= RETRY_SECS) {
        retry(e,out);
    }
}

/*--- YooHoo/2U2 handshake and FTS-0001 transfers -------------------------*/

#define SOH 0x01
#define EOT 0x04
#define ENQ 0x05
#define ACK 0x06
#define NAK 0x15
#define SYN 0x16
#define CAN 0x18
#define SUB 0x1A
#define US  0x1F

/*--- YooHoo/2U2 ----------------------------------------------------------*/

enum { Y_WAITPKT, Y_PKT, Y_WAITENQ, Y_WAITACK,
      Y_C_ENQ, Y_C_ACK, Y_C_YOO };      /* the calling side                */

static VOID
put16(UCHAR *p, UINT v)
{
    p[0]=(UCHAR)v;
    p[1]=(UCHAR)(v>>8);
}

static UINT
get16(const UCHAR *p)
{
    return((UINT)p[0]|((UINT)p[1]<<8));
}

static INT
hello(const struct yoohello *h, UCHAR *out)
{
    UCHAR *d=out+1;
    USHORT crc;

    out[0]=US;
    memset(d,0,128);
    put16(d,'o');
    put16(d+2,1);
    put16(d+4,0x00FF);                  /* no product code assigned        */
    put16(d+6,2);
    put16(d+8,10);
    dbsncpy((CHAR *)d+10,h->name,59);
    dbsncpy((CHAR *)d+70,h->sysop,19);
    put16(d+90,h->zone);
    put16(d+92,h->net);
    put16(d+94,h->node);
    put16(d+96,h->point);
    dbsncpy((CHAR *)d+98,h->password,8);
    put16(d+114,h->caps);
    crc=dbscrc16(d,128);
    d[128]=(UCHAR)(crc>>8);
    d[129]=(UCHAR)crc;
    return(131);
}

static VOID
unpack(const UCHAR *d, struct yoohello *h)
{
    memset(h,0,sizeof(*h));
    memcpy(h->name,d+10,59);
    memcpy(h->sysop,d+70,19);
    h->zone=get16(d+90);
    h->net=get16(d+92);
    h->node=get16(d+94);
    h->point=get16(d+96);
    memcpy(h->password,d+98,8);
    h->caps=get16(d+114);
}

INT
dbsYooStart(struct yoo *y, const struct yoohello *us, UCHAR *out)
{
    memset(y,0,sizeof(*y));
    y->us=us;
    out[0]=ENQ;
    return(1);
}

/*
 * dbsYooCall - we placed the call
 */
INT
dbsYooCall(struct yoo *y, const struct yoohello *us, UCHAR *out)
{
    memset(y,0,sizeof(*y));
    y->us=us;
    y->calling=1;
    y->step=Y_C_ENQ;
    out[0]=YOOHOO;
    return(1);
}

INT
dbsYooInput(struct yoo *y, const UCHAR *p, INT n, UCHAR *out)
{
    INT nout=0;
    USHORT crc;

    while (n-- > 0 && y->state == OLD_RUNNING) {
        INT c=*p++;

        switch (y->step) {
        case Y_WAITPKT:
            if (c == US) {
                y->step=Y_PKT;
                y->len=0;
            }
            else if (c == YOOHOO && nout < 4) { /* still asking       */
                out[nout++]=ENQ;
            }
            break;
        case Y_PKT:
            y->buf[y->len++]=(UCHAR)c;
            if (y->len < 130) {
                break;
            }
            crc=(USHORT)((y->buf[128]<<8)|y->buf[129]);
            if (crc != dbscrc16(y->buf,128)) {
                out[nout++]='?';
                y->step=Y_WAITPKT;
                if (++y->tries > 9) y->state=OLD_FAILED;
                break;
            }
            unpack(y->buf,&y->them);
            out[nout++]=ACK;
            if (y->calling) {           /* both hellos are done            */
                y->state=OLD_DONE;
                break;
            }
            out[nout++]=YOOHOO;
            y->step=Y_WAITENQ;
            y->tries=y->waited=0;
            break;
        case Y_C_ENQ:
            if (c == ENQ) {
                nout+=hello(y->us,out+nout);
                y->step=Y_C_ACK;
                y->tries=y->waited=0;
            }
            break;
        case Y_C_ACK:
            if (c == ACK) {
                y->step=Y_C_YOO;
                y->waited=0;
            }
            else if (c == '?') {
                if (++y->tries > 9) y->state=OLD_FAILED;
                else nout+=hello(y->us,out+nout);
            }
            break;
        case Y_C_YOO:
            if (c == YOOHOO) {
                out[nout++]=ENQ;
                y->step=Y_WAITPKT;
                y->waited=0;
            }
            break;
        case Y_WAITENQ:
            if (c == ENQ) {
                nout+=hello(y->us,out+nout);
                y->step=Y_WAITACK;
                y->waited=0;
            }
            break;
        case Y_WAITACK:
            if (c == ACK) {
                y->state=OLD_DONE;
            }
            else if (c == '?') {        /* a second ENQ is only an echo */
                if (++y->tries > 9) y->state=OLD_FAILED;
                else nout+=hello(y->us,out+nout);
            }
            break;
        }
    }
    return(nout);
}

INT
dbsYooTick(struct yoo *y, INT seconds, UCHAR *out)
{
    if (y->state != OLD_RUNNING || (y->waited+=seconds) < 10) {
        return(0);
    }
    y->waited=0;
    if (++y->tries > 6) {
        y->state=OLD_FAILED;
        return(0);
    }
    if (y->step == Y_WAITPKT || y->step == Y_PKT) {
        y->step=Y_WAITPKT;
        out[0]=ENQ;
        return(1);
    }
    if (y->step == Y_WAITENQ || y->step == Y_C_ENQ) {
        out[0]=YOOHOO;
        return(1);
    }
    return(0);
}

/*--- XMODEM receive ------------------------------------------------------*/

enum { R_START, R_BLOCK, R_NEXT,        /* R_NEXT: between blocks          */
      R_NAME, R_NAMEOK };               /* Modem7: name, then its check    */
enum { S_WAITGO, S_WAITACK, S_WAITEOT,
      S_NAME, S_CHECK, S_HEADGO };      /* Modem7 name, then block 0       */

static VOID
xmfail(struct xm *x)
{
    if (x->open) {
        x->open=0;
        x->io->end(x->ctx,0);
    }
    x->state=OLD_FAILED;
}

static INT
askfile(struct xm *x, UCHAR *out)
{
    x->step=R_START;
    x->len=0;
    x->blk=0;
    x->size=-1;
    x->got=0;
    x->name[0]='\0';
    x->waited=0;
    out[0]=x->crc ? 'C' : NAK;
    return(1);
}

INT
dbsXrStart(struct xm *x,           /* transfer state */
           const struct xmio *io,  /* file callbacks */
           VOID *ctx,              /* passed back to the callbacks */
           UCHAR *out)             /* bytes to send */
{
    memset(x,0,sizeof(*x));
    x->io=io;
    x->ctx=ctx;
    x->crc=1;
    return(askfile(x,out));
}

static INT
blocklen(const struct xm *x)            /* TeLink header: always checksum  */
{
    return(x->buf[0] == SYN || !x->crc ? 132 : 133);
}

static INT
sum(const UCHAR *p)
{
    INT i, s=0;

    for (i=0 ; i < 128 ; i++) s+=p[i];
    return(s&0xFF);
}

static INT
block(struct xm *x, UCHAR *out)         /* a whole block is in buf         */
{
    const UCHAR *d=x->buf+3;
    UCHAR num=x->buf[1];
    INT good, n;

    x->len=0;
    good=(UCHAR)(~x->buf[2]) == num;
    if (good && blocklen(x) == 133) {
        good=dbscrc16(d,128) == (USHORT)((x->buf[131]<<8)|x->buf[132]);
    }
    else if (good) {
        good=sum(d) == x->buf[131];
    }
    if (!good) {
        if (++x->tries > 9) {
            xmfail(x);
            return(0);
        }
        out[0]=NAK;
        return(1);
    }
    x->tries=0;
    if (!x->open && x->blk == 0 && num == 0) { /* header block        */
        if (d[8] != '\0') {             /* else keep the Modem7 name       */
            memcpy(x->name,d+8,16);
            x->name[16]='\0';
        }
        for (n=(INT)strlen(x->name) ; n > 0 && x->name[n-1] == ' ' ; ) {
            x->name[--n]='\0';
        }
        x->size=(LONG)get16(d)|((LONG)get16(d+2)<<16);
        if (x->size < 0 || !x->io->begin(x->ctx,x->name,x->size)) {
            xmfail(x);
            return(0);
        }
        x->open=1;
        x->step=R_NEXT;
        out[0]=ACK;
        return(1);
    }
    if (num == (UCHAR)(x->blk+1)) {
        if (!x->open) {
            if (!x->io->begin(x->ctx,x->name,x->size)) {
                xmfail(x);
                return(0);
            }
            x->open=1;
        }
        n=128;
        if (x->size >= 0 && x->size-x->got < 128) {
            n=(INT)(x->size-x->got);
        }
        if (n > 0 && !x->io->write(x->ctx,d,n)) {
            xmfail(x);
            return(0);
        }
        x->got+=n;
        x->blk++;
        x->step=R_NEXT;
    }
    else if (num != (UCHAR)x->blk) {    /* a streaming       */
        return(0);                      /* sender ran ahead  */
    }
    out[0]=ACK;
    return(1);
}

static INT
namerestart(struct xm *x, UCHAR *out)
{
    x->step=R_START;
    x->waited=0;
    x->m7[0]='\0';
    out[0]=NAK;
    return(1);
}

static INT
namebyte(struct xm *x, INT c, UCHAR *out) /* Modem7: 8+3, SUB      */
{
    if (x->step == R_NAMEOK) {
        if (c != ACK) {
            return(namerestart(x,out));
        }
        x->step=R_START;
        x->waited=0;
        strcpy(x->name,x->m7);
        out[0]=NAK;                     /* now the first block             */
        return(1);
    }
    if (c == 'u') {
        return(namerestart(x,out));
    }
    if (c == EOT) {
        x->state=OLD_DONE;
        return(0);
    }
    x->waited=0;
    x->msum=(x->msum+c)&0xFF;
    if (c == SUB) {
        if (x->mlen > 0 && x->m7[x->mlen-1] == '.') x->mlen--;
        x->m7[x->mlen]='\0';
        x->step=R_NAMEOK;
        out[0]=(UCHAR)x->msum;
        return(1);
    }
    if (x->mlen > 14) {
        return(namerestart(x,out));
    }
    if (c != ' ') x->m7[x->mlen++]=(CHAR)c;
    if (++x->tries == 8) x->m7[x->mlen++]='.';
    out[0]=ACK;
    return(1);
}

static INT
rxbyte(struct xm *x, INT c, UCHAR *out)
{
    if (x->step == R_BLOCK) {
        x->buf[x->len++]=(UCHAR)c;
        if (x->len < blocklen(x)) {
            return(0);
        }
        x->step=x->open ? R_NEXT : R_START;
        return(block(x,out));
    }
    if (x->step == R_NAME || x->step == R_NAMEOK) {
        return(namebyte(x,c,out));
    }
    if (c == CAN) {
        if (++x->cans > 1) xmfail(x);
        return(0);
    }
    x->cans=0;
    if (c == ACK && x->step == R_START && !x->open && !x->crc) {
        x->step=R_NAME;                 /* a Modem7 name is coming         */
        x->mlen=x->msum=x->tries=0;
        x->waited=0;
        return(0);
    }
    if (c == TSYNCH && x->step == R_START && !x->open) {
        out[0]=x->crc ? 'C' : NAK;      /* the caller is still asking      */
        return(1);
    }
    if (c == SOH || (c == SYN && x->step == R_START)) {
        x->buf[0]=(UCHAR)c;
        x->len=1;
        x->step=R_BLOCK;
        x->waited=0;
        return(0);
    }
    if (c != EOT) {
        return(0);
    }
    if (!x->open) {                     /* nothing more to come            */
        x->state=OLD_DONE;
        return(0);
    }
    if (x->size >= 0 && x->got < x->size) { /* too soon: noise     */
        if (++x->tries > 9) {
            xmfail(x);
            return(0);
        }
        out[0]=NAK;
        return(1);
    }
    x->open=0;
    if (!x->io->end(x->ctx,1)) {
        x->state=OLD_FAILED;
        return(0);
    }
    out[0]=ACK;
    return(1+askfile(x,out+1));
}

/*--- XMODEM send ---------------------------------------------------------*/

static INT
sendblock(struct xm *x, UCHAR *out)     /* block x->blk           */
{
    UCHAR *d=out+3;
    USHORT crc;
    LONG at;
    INT n;

    out[0]=SOH;
    out[1]=(UCHAR)x->blk;
    out[2]=(UCHAR)~out[1];
    if (x->blk == 0) {                  /* SEAlink header, no overdrive    */
        memset(d,0,128);
        put16(d,(UINT)x->size);
        put16(d+2,(UINT)(x->size>>16));
        dbsncpy((CHAR *)d+8,x->name,16);
        DBSSTRCPY((CHAR *)d+25,8,"DBSMail");
        if (!x->crc) {                  /* asked with NAK: a TeLink header */
            out[0]=SYN;
            for (n=(INT)strlen(x->name) ; n < 16 ; n++) {
                d[8+n]=' ';
            }
        }
    }
    else {
        at=(x->blk-1)*128L;
        n=x->size-at < 128 ? (INT)(x->size-at) : 128;
        memset(d,SUB,128);
        if (x->io->read(x->ctx,x->file,at,d,n) != n) {
            out[0]=out[1]=CAN;
            xmfail(x);
            return(2);
        }
    }
    x->step=S_WAITACK;
    x->waited=0;
    if (x->crc) {
        crc=dbscrc16(d,128);
        d[128]=(UCHAR)(crc>>8);
        d[129]=(UCHAR)crc;
        return(133);
    }
    d[128]=(UCHAR)sum(d);
    return(132);
}

INT
dbsXsStart(struct xm *x,           /* transfer state */
           const struct xmio *io,  /* file callbacks */
           VOID *ctx,              /* passed back to the callbacks */
           UCHAR *out)             /* bytes to send */
{
    memset(x,0,sizeof(*x));
    x->io=io;
    x->ctx=ctx;
    x->sending=1;
    x->step=S_WAITGO;
    out[0]=TSYNCH;
    return(1);
}

static VOID
name7(const CHAR *name, CHAR *to)       /* 11 characters, no dot           */
{
    const CHAR *dot=strrchr(name,'.');
    INT i, n=dot != NULL ? (INT)(dot-name) : (INT)strlen(name);

    memset(to,' ',11);
    for (i=0 ; i < n && i < 8 ; i++) to[i]=(CHAR)toupper((UCHAR)name[i]);
    for (i=0 ; dot != NULL && i < 3 && dot[i+1] != '\0' ; i++) {
        to[8+i]=(CHAR)toupper((UCHAR)dot[i+1]);
    }
    to[11]=SUB;
}

static INT
nameagain(struct xm *x, UCHAR *out)     /* wait for another NAK   */
{
    x->step=S_WAITGO;
    x->waited=0;
    x->mtries++;
    out[0]='u';
    return(1);
}

static INT
txbyte(struct xm *x, INT c, UCHAR *out)
{
    LONG last=(x->size+127)/128;
    CHAR nm[12];
    INT i, sum7;

    if (x->step == S_NAME) {
        if (c != ACK) {
            return(nameagain(x,out));
        }
        name7(x->name,nm);
        out[0]=(UCHAR)nm[x->mlen];
        if (x->mlen++ == 11) x->step=S_CHECK;
        x->waited=0;
        return(1);
    }
    if (x->step == S_CHECK) {
        name7(x->name,nm);
        for (sum7=0, i=0 ; i < 12 ; i++) sum7+=(UCHAR)nm[i];
        if (c != (sum7&0xFF)) {
            return(nameagain(x,out));
        }
        x->step=S_HEADGO;
        x->waited=0;
        out[0]=ACK;
        return(1);
    }
    if (x->skip > 0) {                  /* SEAlink's numbered ACK and NAK  */
        if ((x->skip == 2 && c == x->skipblk)
         || (x->skip == 1 && c == (UCHAR)~x->skipblk)) {
            if (--x->skip == 0) x->sea=1;
            return(0);
        }
        x->skip=0;
    }
    if (c == CAN) {
        if (++x->cans > 1) xmfail(x);
        return(0);
    }
    x->cans=0;
    if (x->step == S_WAITGO || x->step == S_HEADGO) {
        if (c != 'C' && c != NAK) {
            return(0);
        }
        x->crc=c == 'C';
        x->tries=0;
        if (!x->io->file(x->ctx,x->file,x->name,&x->size)) {
            out[0]=EOT;
            x->state=OLD_DONE;
            return(1);
        }
        x->blk=0;
        if (x->step == S_WAITGO && c == NAK && x->mtries < 3) {
            name7(x->name,nm);          /* an old receiver: Modem7 name    */
            out[0]=ACK;
            out[1]=(UCHAR)nm[0];
            x->mlen=1;
            x->step=S_NAME;
            x->waited=0;
            return(2);
        }
        x->mtries=0;
        return(sendblock(x,out));
    }
    if (c == ACK) {
        x->tries=0;
        if (x->blk == 0 || x->sea) {    /* the header's ACK tells the kind */
            x->skip=2;
            x->skipblk=(UCHAR)(x->step == S_WAITEOT ? last+1
                                                  : x->blk);
        }
        if (x->step == S_WAITEOT) {
            x->io->sent(x->ctx,x->file++);
            x->step=S_WAITGO;
            x->waited=0;
            return(0);
        }
        if (x->blk++ < last) {
            return(sendblock(x,out));
        }
        x->step=S_WAITEOT;
        x->waited=0;
        out[0]=EOT;
        return(1);
    }
    if (c == NAK) {
        if (++x->tries > 9) {
            xmfail(x);
            return(0);
        }
        if (x->sea) {
            x->skip=2;
            x->skipblk=(UCHAR)x->blk;
        }
        if (x->blk == 0 && x->step == S_WAITACK && x->tries > 3 && last > 0) {
            x->blk=1;                   /* plain XMODEM: no header for it  */
            x->tries=0;
        }
        if (x->step == S_WAITEOT) {
            out[0]=EOT;
            return(1);
        }
        return(sendblock(x,out));
    }
    return(0);
}

INT
dbsXmByte(struct xm *x, INT c, UCHAR *out)
{
    if (x->state != OLD_RUNNING) {
        return(0);
    }
    return(x->sending ? txbyte(x,c,out) : rxbyte(x,c,out));
}

INT
dbsXmTick(struct xm *x, INT seconds, UCHAR *out)
{
    if (x->state != OLD_RUNNING) {
        return(0);
    }
    x->waited+=seconds;
    if (x->sending) {
        if ((x->step == S_NAME || x->step == S_CHECK) && x->waited >= 2) {
            return(nameagain(x,out));
        }
        if (x->waited < 20) {
            return(0);
        }
        x->waited=0;
        if (++x->tries > 5) {
            xmfail(x);
            return(0);
        }
        if (x->step == S_WAITGO) {
            out[0]=TSYNCH;
            return(1);
        }
        if (x->step == S_WAITEOT) {
            out[0]=EOT;
            return(1);
        }
        if (x->step == S_HEADGO) {
            return(0);
        }
        return(sendblock(x,out));
    }
    if ((x->step == R_NAME || x->step == R_NAMEOK) && x->waited >= 2) {
        if (++x->tries > 9) {
            xmfail(x);
            return(0);
        }
        return(namerestart(x,out));
    }
    if (x->waited < (x->step == R_START ? 5 : x->step == R_BLOCK ? 8 : 15)) {
        return(0);
    }
    x->waited=0;
    if (++x->tries > 9) {
        xmfail(x);
        return(0);
    }
    if (x->step == R_START) {
        if (x->tries > 4) x->crc=0;
        out[0]=x->crc ? 'C' : NAK;
        return(1);
    }
    x->len=0;
    x->step=x->open ? R_NEXT : R_START;
    out[0]=NAK;
    return(1);
}

/*--- BinkP, calling and answering ----------------------------------------*/

enum { M_NUL, M_ADR, M_PWD, M_FILE, M_OK, M_EOB, M_GOT, M_ERR, M_BSY, M_GET,
      M_SKIP };

typedef ULONG u32;

/*--- MD5 (RFC 1321), only for CRAM-MD5 -----------------------------------*/

static const u32 mdk[64]={
 0xd76aa478UL,0xe8c7b756UL,0x242070dbUL,0xc1bdceeeUL,0xf57c0fafUL,
 0x4787c62aUL,0xa8304613UL,0xfd469501UL,0x698098d8UL,0x8b44f7afUL,
 0xffff5bb1UL,0x895cd7beUL,0x6b901122UL,0xfd987193UL,0xa679438eUL,
 0x49b40821UL,0xf61e2562UL,0xc040b340UL,0x265e5a51UL,0xe9b6c7aaUL,
 0xd62f105dUL,0x02441453UL,0xd8a1e681UL,0xe7d3fbc8UL,0x21e1cde6UL,
 0xc33707d6UL,0xf4d50d87UL,0x455a14edUL,0xa9e3e905UL,0xfcefa3f8UL,
 0x676f02d9UL,0x8d2a4c8aUL,0xfffa3942UL,0x8771f681UL,0x6d9d6122UL,
 0xfde5380cUL,0xa4beea44UL,0x4bdecfa9UL,0xf6bb4b60UL,0xbebfbc70UL,
 0x289b7ec6UL,0xeaa127faUL,0xd4ef3085UL,0x04881d05UL,0xd9d4d039UL,
 0xe6db99e5UL,0x1fa27cf8UL,0xc4ac5665UL,0xf4292244UL,0x432aff97UL,
 0xab9423a7UL,0xfc93a039UL,0x655b59c3UL,0x8f0ccc92UL,0xffeff47dUL,
 0x85845dd1UL,0x6fa87e4fUL,0xfe2ce6e0UL,0xa3014314UL,0x4e0811a1UL,
 0xf7537e82UL,0xbd3af235UL,0x2ad7d2bbUL,0xeb86d391UL};

static const INT mds[16]={7,12,17,22,5,9,14,20,4,11,16,23,6,10,15,21};

static VOID
md5(const UCHAR *msg, INT len, UCHAR *out) /* len <= 183     */
{
    static UCHAR buf[256];
    u32 h[4], w[16], a, b, c, d, f, t;
    INT i, g, at, total;

    total=((len+8)/64+1)*64;
    memset(buf,0,sizeof(buf));
    memcpy(buf,msg,len);
    buf[len]=0x80;
    buf[total-8]=(UCHAR)(len<<3);
    buf[total-7]=(UCHAR)(len>>5);
    h[0]=0x67452301UL; h[1]=0xefcdab89UL; h[2]=0x98badcfeUL; h[3]=0x10325476UL;
    for (at=0 ; at < total ; at+=64) {
        for (i=0 ; i < 16 ; i++) {
            w[i]=(u32)buf[at+i*4]|((u32)buf[at+i*4+1]<<8)
               |((u32)buf[at+i*4+2]<<16)|((u32)buf[at+i*4+3]<<24);
        }
        a=h[0]; b=h[1]; c=h[2]; d=h[3];
        for (i=0 ; i < 64 ; i++) {
            if (i < 16)      { f=(b&c)|(~b&d); g=i; }
            else if (i < 32) { f=(d&b)|(~d&c); g=(5*i+1)&15; }
            else if (i < 48) { f=b^c^d;        g=(3*i+5)&15; }
            else             { f=c^(b|~d);     g=(7*i)&15; }
            t=(a+f+mdk[i]+w[g])&0xFFFFFFFFUL;
            g=mds[(i/16)*4+(i&3)];
            a=d; d=c; c=b;
            b=(b+(((t<<g)|(t>>(32-g)))&0xFFFFFFFFUL))&0xFFFFFFFFUL;
        }
        h[0]=(h[0]+a)&0xFFFFFFFFUL; h[1]=(h[1]+b)&0xFFFFFFFFUL;
        h[2]=(h[2]+c)&0xFFFFFFFFUL; h[3]=(h[3]+d)&0xFFFFFFFFUL;
    }
    for (i=0 ; i < 16 ; i++) {
        out[i]=(UCHAR)(h[i/4]>>((i&3)*8));
    }
}

static INT
dbshex(INT c)
{
    if (c >= '0' && c <= '9') return(c-'0');
    if (c >= 'a' && c <= 'f') return(c-'a'+10);
    if (c >= 'A' && c <= 'F') return(c-'A'+10);
    return(-1);
}

VOID
dbsCramMd5(const CHAR *password,  /* link password */
           const CHAR *hexchal,   /* challenge, in hex */
           CHAR *hex33)           /* reply: 32 hex digits and a NUL */
{
    static UCHAR key[64], text[64+64+4], outer[64+16];
    UCHAR sum[16];
    INT i, n=0, len=(INT)strlen(password);

    while (n < 64 && dbshex(hexchal[0]) >= 0 && dbshex(hexchal[1]) >= 0) {
        text[64+n++]=(UCHAR)(dbshex(hexchal[0])*16+dbshex(hexchal[1]));
        hexchal+=2;
    }
    memset(key,0,sizeof(key));
    memcpy(key,password,len > 64 ? 64 : len);
    for (i=0 ; i < 64 ; i++) {
        text[i]=key[i]^0x36;
        outer[i]=key[i]^0x5c;
    }
    md5(text,64+n,sum);
    memcpy(outer+64,sum,16);
    md5(outer,64+16,sum);
    for (i=0 ; i < 16 ; i++) {
        dbsputf(hex33+i*2,"%02x",sum[i]);
    }
}

/*--- the session ---------------------------------------------------------*/

static VOID
put(struct bink *b, INT cmd, const CHAR *arg) /* queue a command frame     */
{
    INT n=(INT)strlen(arg)+1;

    if (b->nctl+n+2 > BINK_CTL) {
        b->state=BINK_FAILED;
        return;
    }
    b->ctl[b->nctl++]=(CHAR)(0x80|(n>>8));
    b->ctl[b->nctl++]=(CHAR)n;
    b->ctl[b->nctl++]=(CHAR)cmd;
    memcpy(b->ctl+b->nctl,arg,n-1);
    b->nctl+=n-1;
}

static VOID
note(struct bink *b, const CHAR *what, const CHAR *text)
{
    CHAR line[100];

    sprintf(line,"%s %.70s",what,text);
    b->io->note(b->ctx,line);
}

static VOID
binkfail(struct bink *b, const CHAR *what, const CHAR *text)
{
    note(b,what,text);
    if (b->rxopen) {
        b->rxopen=0;
        b->io->end(b->ctx,0);
    }
    b->state=BINK_FAILED;
}

static VOID
begin(struct bink *b,           /* session state */
      const struct binkio *io,  /* file callbacks */
      VOID *ctx,                /* passed back to the callbacks */
      const CHAR *addresses,    /* our addresses */
      const CHAR *system,       /* our system name */
      const CHAR *version)      /* our version */
{
    CHAR line[100];

    b->io=io;
    b->ctx=ctx;
    b->addresses=addresses;
    b->cur=-1;
    sprintf(line,"SYS %.80s",system);
    put(b,M_NUL,line);
    sprintf(line,"VER DBSMail/%.20s binkp/1.0",version);
    put(b,M_NUL,line);
    put(b,M_ADR,addresses);
}

VOID
dbsBinkStart(struct bink *b,           /* session state */
             const struct binkio *io,  /* file callbacks */
             VOID *ctx,                /* passed back to the callbacks */
             const CHAR *addresses,    /* our addresses */
             const CHAR *password,     /* link password */
             const CHAR *system,       /* our system name */
             const CHAR *version)      /* our version */
{
    memset(b,0,sizeof(*b));
    b->password=password;
    begin(b,io,ctx,addresses,system,version);
}

VOID
dbsBinkAnswer(struct bink *b,           /* session state */
              const struct binkio *io,  /* file callbacks */
              VOID *ctx,                /* passed back to the callbacks */
              const CHAR *addresses,    /* our addresses */
              const CHAR *challenge,    /* CRAM-MD5 challenge we sent */
              const CHAR *system,       /* our system name */
              const CHAR *version)      /* our version */
{
    CHAR line[160];

    memset(b,0,sizeof(*b));
    b->answering=1;
    b->password="";
    sprintf(b->challenge,"%.128s",challenge);
    sprintf(line,"OPT CRAM-MD5-%s",b->challenge);
    put(b,M_NUL,line);
    begin(b,io,ctx,addresses,system,version);
}

static INT
samehex(const CHAR *a, const CHAR *b)
{
    while (*a != '\0' && dbshex(*a) == dbshex(*b)) {
        a++;
        b++;
    }
    return(*a == '\0' && *b == '\0');
}

INT
dbsBinkPassOk(const CHAR *password, const CHAR *challenge, const CHAR *given)
{
    CHAR sum[33];

    if (password[0] == '\0') {
        return(0);
    }
    if (strncmp(given,"CRAM-MD5-",9) == 0) {
        dbsCramMd5(password,challenge,sum);
        return(samehex(sum,given+9));
    }
    return(strcmp(password,given) == 0);
}

static VOID
login(struct bink *b)
{
    CHAR line[48], sum[33];

    if (b->password[0] == '\0') {
        put(b,M_PWD,"-");
    }
    else if (b->challenge[0] != '\0') {
        dbsCramMd5(b->password,b->challenge,sum);
        sprintf(line,"CRAM-MD5-%s",sum);
        put(b,M_PWD,line);
    }
    else {
        put(b,M_PWD,b->password);
    }
    b->pwsent=1;
}

/*
 * fileargs - "name size time [offset]"
 */
static INT
fileargs(const CHAR *p,  /* argument text */
         CHAR *name,     /* file name out */
         INT max,        /* its size */
         LONG *size,     /* file size out */
         LONG *when,     /* file time out */
         LONG *at)       /* offset out */
{
    INT n=0;

    while (*p != '\0' && *p != ' ') {
        if (p[0] == '\\' && p[1] == 'x' && dbshex(p[2]) >= 0
         && dbshex(p[3]) >= 0) {
            if (n < max-1) name[n++]=(CHAR)(dbshex(p[2])*16+dbshex(p[3]));
            p+=4;
        }
        else {
            if (n < max-1) name[n++]=*p;
            p++;
        }
    }
    name[n]='\0';
    *size=*when=*at=0;
    if (*p != ' ') return(0);
    *size=strtol(p+1,(CHAR **)&p,10);
    if (*p != ' ') return(0);
    *when=strtol(p+1,(CHAR **)&p,10);
    if (*p == ' ') *at=strtol(p+1,NULL,10);
    return(n > 0 && *size >= 0);
}

static VOID
offer(struct bink *b, LONG at)
{
    CHAR line[100];

    sprintf(line,"%s %ld %ld %ld",b->curname,b->cursize,b->curwhen,at);
    put(b,M_FILE,line);
    b->curat=at;
}

static VOID
finishrx(struct bink *b)
{
    CHAR line[160];

    b->rxopen=0;
    if (b->io->end(b->ctx,1)) {
        sprintf(line,"%s %ld %ld",b->rxname,b->rxsize,b->rxwhen);
        put(b,M_GOT,line);
    }
}

static VOID
command(struct bink *b)
{
    CHAR name[64];
    const CHAR *arg=b->cmd+1;
    CHAR *p;
    LONG size, when, at;
    INT i, cmd=(UCHAR)b->cmd[0];

    switch (cmd) {
    case M_NUL:
        if ((p=strstr(b->cmd+1,"CRAM-MD5-")) != NULL
         && strncmp(arg,"OPT ",4) == 0) {
            for (i=0,p+=9 ; i < 128 && dbshex(*p) >= 0 ; i++,p++) {
                b->challenge[i]=*p;
            }
            b->challenge[i]='\0';
        }
        return;
    case M_ADR:
        sprintf(b->theiradr,"%.199s",arg);
        if (!b->answering && !b->pwsent) login(b);
        return;
    case M_PWD:
        if (b->answering && !b->authed) {
            i=b->theiradr[0] == '\0' ? -1
                                : b->io->auth(b->ctx,b->theiradr,arg);
            if (i < 0) {
                put(b,M_ERR,"Bad password");
                b->state=BINK_FAILED;
                return;
            }
            b->authed=1;
            b->secure=i;
            put(b,M_OK,i ? "secure" : "non-secure");
        }
        return;
    case M_OK:
        if (b->answering) return;
        b->authed=1;
        b->secure=b->password[0] != '\0' && strcmp(arg,"non-secure") != 0;
        return;
    case M_ERR:
        binkfail(b,"Remote error:",arg);
        return;
    case M_BSY:
        binkfail(b,"Remote busy:",arg);
        return;
    case M_EOB:
        b->eobgot=1;
        return;
    case M_FILE:
        if (!b->authed) {
            binkfail(b,"File before","login");
            return;
        }
        if (b->rxopen) {
            b->rxopen=0;
            b->io->end(b->ctx,0);
        }
        if (!fileargs(arg,name,sizeof(name),&size,&when,&at)) {
            binkfail(b,"Bad file offer:",arg);
            return;
        }
        for (i=0 ; i < (INT)sizeof(b->rxname)-1 && arg[i] != '\0' && arg[i] != ' ' ; i++) {
            b->rxname[i]=arg[i];
        }
        b->rxname[i]='\0';
        b->rxsize=b->rxleft=size;
        b->rxwhen=when;
        if (at != 0 || !b->io->begin(b->ctx,name,size)) {
            CHAR line[160];

            sprintf(line,"%s %ld %ld",b->rxname,size,when);
            put(b,M_SKIP,line);
            b->rxleft=0;
            return;
        }
        b->rxopen=1;
        if (b->rxleft == 0) finishrx(b);
        return;
    case M_GOT:
    case M_SKIP:
        if (!fileargs(arg,name,sizeof(name),&size,&when,&at)) return;
        for (i=0 ; i < b->next ; i++) {
            CHAR mine[16];
            LONG s2, w2;

            if (b->io->outfile(b->ctx,i,mine,&s2,&w2)
             && strcmp(mine,name) == 0) {
                if (cmd == M_GOT) b->io->sent(b->ctx,i);
                else note(b,"Remote skipped",name);
                if (i == b->cur) b->cur=-1;
                if (b->waiting > 0) b->waiting--;
                break;
            }
        }
        return;
    case M_GET:
        if (!fileargs(arg,name,sizeof(name),&size,&when,&at)) return;
        if (b->cur >= 0 && strcmp(name,b->curname) == 0 && at >= 0
         && at <= b->cursize) {
            offer(b,at);
        }
        return;
    }
}

VOID
dbsBinkInput(struct bink *b,  /* session state */
             const CHAR *p,   /* received data */
             INT n)           /* its length */
{
    while (n > 0 && b->state == BINK_RUNNING) {
        if (b->hdr < 2) {
            UCHAR c=(UCHAR)*p++;

            n--;
            if (b->hdr++ == 0) {
                b->iscmd=c >= 0x80;
                b->len=(UINT)(c&0x7F)<<8;
            }
            else {
                b->len|=c;
                b->got=0;
                if (b->len == 0) b->hdr=0;
            }
            continue;
        }
        {
            UINT take=b->len-b->got;

            if (take > (UINT)n) take=n;
            if (b->iscmd) {
                if (b->got < BINK_CMD) {
                    memcpy(b->cmd+b->got,p,
                      take < BINK_CMD-b->got ? take : BINK_CMD-b->got);
                }
            }
            else if (b->rxopen) {
                INT use=(LONG)take > b->rxleft ? (INT)b->rxleft : (INT)take;

                if (use > 0 && !b->io->write(b->ctx,p,use)) {
                    binkfail(b,"Cannot write",b->rxname);
                    return;
                }
                b->rxleft-=use;
                if (b->rxleft == 0) finishrx(b);
            }
            p+=take;
            n-=take;
            b->got+=take;
            if (b->got == b->len) {
                b->hdr=0;
                if (b->iscmd) {
                    b->cmd[b->len < BINK_CMD ? b->len : BINK_CMD]='\0';
                    command(b);
                }
            }
        }
    }
}

INT
dbsBinkOutput(struct bink *b,  /* session state */
              CHAR *buf,       /* where the frame goes */
              INT max)         /* its size */
{
    INT n;

    if (b->nctl > 0) {                  /* commands first                  */
        n=b->nctl < max ? b->nctl : max;
        memcpy(buf,b->ctl,n);
        memmove(b->ctl,b->ctl+n,b->nctl-n);
        b->nctl-=n;
        return(n);
    }
    if (b->state != BINK_RUNNING || !b->authed) return(0);
    if (b->cur >= 0 && b->curat < b->cursize) {
        n=b->cursize-b->curat > BINK_BLOCK ? BINK_BLOCK
                                    : (INT)(b->cursize-b->curat);
        if (b->io->read(b->ctx,b->cur,b->curat,buf+2,n) != n) {
            binkfail(b,"Cannot read",b->curname);
            return(0);
        }
        buf[0]=(CHAR)(n>>8);
        buf[1]=(CHAR)n;
        b->curat+=n;
        return(n+2);
    }
    b->cur=-1;
    if (!b->eobsent) {
        if (b->io->outfile(b->ctx,b->next,b->curname,&b->cursize,
                       &b->curwhen)) {
            b->cur=b->next++;
            b->waiting++;
            offer(b,0L);
        }
        else if (b->answering && !b->eobgot) {
            return(0);                  /* they may yet ask for files      */
        }
        else {
            put(b,M_EOB,"");
            b->eobsent=1;
        }
        return(dbsBinkOutput(b,buf,max));
    }
    if (b->eobgot && b->waiting == 0 && !b->rxopen) {
        b->state=BINK_DONE;
    }
    return(0);
}
