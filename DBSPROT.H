/****************************************************************************
 *                                                                          *
 *   DBSMail - FidoNet mailer / tosser for Worldgroup               v2.10e  *
 *                                                                          *
 *   DBSPROT.H - session protocols: EMSI, XMODEM family, YooHoo, BinkP      *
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

#ifndef DBSPROT_H
#define DBSPROT_H

#include "DBSTYPES.H"


/*--- the EMSI handshake (FSC-0056) ---------------------------------------*/

/* DBSMail - FidoNet mailer / tosser for Worldgroup
   (C) Copyright DachshBoard Software
   DBSEMSI.H - the EMSI handshake (FSC-0056)
*/

#define EMSI_LINE    1024               /* longest packet accepted         */
#define EMSI_OUT     1400               /* output buffer size needed       */
#define EMSI_TRIES   6

struct emsiinfo {                       /* what each end tells the other   */
    CHAR addresses[200];                /* space separated, main one first */
    CHAR password[32];
    CHAR link[40];                      /* e.g. "8N1" or "PUA"             */
    CHAR compat[40];                    /* e.g. "ZMO,ZAP"                  */
    CHAR system[64];
    CHAR sysop[40];
    CHAR location[64];
    CHAR mailer[24];
    CHAR version[16];
    CHAR phone[24];                     /* these three may be left empty   */
    CHAR baud[12];
    CHAR flags[24];
};

enum emsistate {
    EMSI_RUNNING,
    EMSI_DONE,                          /* both sides' data exchanged      */
    EMSI_FAILED
};

struct emsi {
    INT calling;                        /* did we place the call?          */
    INT state;                          /* enum emsistate                  */
    INT sent;                           /* our data has been acknowledged  */
    INT got;                            /* their data has been received    */
    INT dated;                          /* our data has gone out once      */
    INT tries;
    INT waited;                         /* seconds since last progress     */
    UINT len;
    const struct emsiinfo *us;
    struct emsiinfo them;
    CHAR line[EMSI_LINE];
};

UINT dbsEmsiDat(const struct emsiinfo *i, CHAR *out, UINT size);
INT dbsEmsiParse(const CHAR *s, struct emsiinfo *i);

VOID dbsEmsiStart(struct emsi *e, INT calling, const struct emsiinfo *us,
              CHAR *out);
VOID dbsEmsiInput(struct emsi *e, const CHAR *p, UINT n, CHAR *out);
VOID dbsEmsiTick(struct emsi *e, INT seconds, CHAR *out);

/*--- the older sessions: the YooHoo/2U2 handshake ------------------------*/

/* DBSMail - FidoNet mailer / tosser for Worldgroup
   (C) Copyright DachshBoard Software
   DBSOLD.H - the older sessions: the YooHoo/2U2 handshake
   (FTS-0006) and FTS-0001 transfers (XMODEM with TeLink/SEAlink headers)
   No input or output of their own: pass in what arrives and send what
   comes back in out[] (at least OLD_OUT bytes).
*/

#define OLD_RUNNING 0
#define OLD_DONE    1
#define OLD_FAILED  2

#define OLD_OUT   200
#define TSYNCH   0xAE
#define YOOHOO   0xF1

struct yoohello {
    CHAR name[60], sysop[20], password[9];
    UINT zone, net, node, point, caps;
};

struct yoo {
    const struct yoohello *us;
    struct yoohello them;
    INT state, step, len, tries, waited, calling;
    UCHAR buf[130];
};

INT dbsYooCall(struct yoo *y,const struct yoohello *us,UCHAR *out);
INT dbsYooStart(struct yoo *y,const struct yoohello *us,UCHAR *out);
INT dbsYooInput(struct yoo *y,const UCHAR *p,INT n,UCHAR *out);
INT dbsYooTick(struct yoo *y,INT seconds,UCHAR *out);

struct xmio {
    /* receiving: name is "" and size -1 without a header block            */
    INT (*begin)(VOID *ctx,const CHAR *name,LONG size);
    INT (*write)(VOID *ctx,const UCHAR *p,INT n);
    INT (*end)(VOID *ctx,INT whole);
    /* sending                                                             */
    INT (*file)(VOID *ctx,INT i,CHAR *name,LONG *size);
    INT (*read)(VOID *ctx,INT i,LONG at,UCHAR *p,INT n);
    VOID (*sent)(VOID *ctx,INT i);
};

struct xm {
    const struct xmio *io;
    VOID *ctx;
    INT state, sending;
    INT step, crc, tries, waited, sea, open, skip, cans;
    INT len;
    UCHAR skipblk;
    UCHAR buf[133];
    INT file;                           /* being sent                      */
    LONG blk, size, got;
    CHAR name[17];
    INT mlen, mtries, msum;             /* Modem7 file name                */
    CHAR m7[17];
};

INT dbsXrStart(struct xm *x,const struct xmio *io,VOID *ctx,UCHAR *out);
INT dbsXsStart(struct xm *x,const struct xmio *io,VOID *ctx,UCHAR *out);
INT dbsXmByte(struct xm *x,INT c,UCHAR *out);
INT dbsXmTick(struct xm *x,INT seconds,UCHAR *out);

/*--- BinkP, both sides (FTS-1026, CRAM-MD5 per FTS-1027) -----------------*/

/* DBSMail - FidoNet mailer / tosser for Worldgroup
   (C) Copyright DachshBoard Software
   DBSBINK.H - BinkP, both sides (FTS-1026, CRAM-MD5 per FTS-1027)
   No input or output of its own: feed it what arrives with dbsBinkInput()
   and send whatever dbsBinkOutput() hands back.
*/

#define BINK_RUNNING  0
#define BINK_DONE     1
#define BINK_FAILED   2

#define BINK_BLOCK 1024                 /* data frame size we send         */
#define BINK_CTL   1600
#define BINK_CMD    512

struct binkio {
    INT (*outfile)(VOID *ctx,INT i,CHAR *name,LONG *size,LONG *when);
    INT (*read)(VOID *ctx,INT i,LONG at,CHAR *buf,INT n);
    VOID (*sent)(VOID *ctx,INT i);
    INT (*begin)(VOID *ctx,const CHAR *name,LONG size);
    INT (*write)(VOID *ctx,const CHAR *buf,INT n);
    INT (*end)(VOID *ctx,INT whole);
    VOID (*note)(VOID *ctx,const CHAR *text);
    /* answering only: -1 refuse, 0 unprotected, 1 password accepted       */
    INT (*auth)(VOID *ctx,const CHAR *addresses,const CHAR *given);
};

struct bink {
    const struct binkio *io;
    VOID *ctx;
    const CHAR *addresses;
    const CHAR *password;
    const CHAR *system;
    const CHAR *version;
    INT state;
    INT answering;
    INT secure;                         /* password sent and accepted      */
    CHAR challenge[130];                /* CRAM-MD5 challenge, in hex      */
    CHAR theiradr[200];
    INT pwsent, authed, eobsent, eobgot;
    /* sending                                                             */
    INT next, cur, waiting;             /* next to offer, being sent       */
    LONG cursize, curat, curwhen;
    CHAR curname[16];
    /* receiving                                                           */
    LONG rxleft, rxsize, rxwhen;
    CHAR rxname[80];
    INT rxopen;
    /* framing                                                             */
    INT hdr, iscmd;
    UINT len, got;
    CHAR cmd[BINK_CMD+1];
    CHAR ctl[BINK_CTL];
    INT nctl;
};

VOID dbsBinkStart(struct bink *b,const struct binkio *io,VOID *ctx,
              const CHAR *addresses,const CHAR *password,
              const CHAR *system,const CHAR *version);
VOID dbsBinkInput(struct bink *b,const CHAR *p,INT n);
VOID dbsBinkAnswer(struct bink *b,const struct binkio *io,VOID *ctx,
               const CHAR *addresses,const CHAR *challenge,
               const CHAR *system,const CHAR *version);
INT dbsBinkPassOk(const CHAR *password,const CHAR *challenge,
              const CHAR *given);
INT dbsBinkOutput(struct bink *b,CHAR *buf,INT max); /* max >= 1100 */
VOID dbsCramMd5(const CHAR *password,const CHAR *hexchal,CHAR *hex33);

#endif
