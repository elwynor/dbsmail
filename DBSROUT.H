/****************************************************************************
 *                                                                          *
 *   DBSMail - FidoNet mailer / tosser for Worldgroup               v2.10e  *
 *                                                                          *
 *   DBSROUT.H - option text, queues, schedules, nodelist, AreaFix, file echo text*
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

#ifndef DBSROUT_H
#define DBSROUT_H

#include <stdio.h>
#include "DBSTOSS.H"

/*--- forum echo addresses and configured network addresses ---------------*/

/* DBSMail - FidoNet mailer / tosser for Worldgroup
   (C) Copyright DachshBoard Software
   DBSCFG.H - forum echo addresses and configured network addresses
*/

#define DBS_TAGSIZ    80                /* echo area tag                   */

struct dbsecho {                        /* "DBS:TAG our-address flag"      */
    CHAR tag[DBS_TAGSIZ];
    CHAR ouradr[30];
    INT noalias;                        /* real names required             */
};

INT dbsParseEcho(const CHAR *adr, const CHAR *prefix, struct dbsecho *e);
INT dbsParseAka(const CHAR *s, INT zonfrm, struct dbsaka *aka);

/*--- what is waiting to be sent to a system ------------------------------*/

/* DBSMail - FidoNet mailer / tosser for Worldgroup
   (C) Copyright DachshBoard Software
   DBSQUE.H - what is waiting to be sent to a system
   The list file for a system is named like its packet and holds one file
   per line: "D<path> AS <name>" (D = delete once sent).
*/

#define DBS_QPATH   128
#define DBS_QMAX     40                 /* files sent in one session       */

struct dbsqfile {
    CHAR path[DBS_QPATH];
    CHAR name[13];                      /* name the other system sees      */
    CHAR del;
    CHAR sent;
};

INT dbsQueueStage(const CHAR *packet, const CHAR *stagedir,
              const CHAR *list, ULONG serial);
INT dbsQueueLoad(const CHAR *list, struct dbsqfile *q, INT max);
INT dbsqueueclean(const CHAR *list, const struct dbsqfile *q, INT n);

/*--- when mail may be sent.  Times and dates are packed the DOS way,  ----*/

/* DBSMail - FidoNet mailer / tosser for Worldgroup
   (C) Copyright DachshBoard Software
   DBSSCHED.H - when mail may be sent.  Times and dates are packed the DOS
   way, as now() and today() give them.
*/

#define FLV_HOLD      1                 /* values of DEFFLV                */
#define FLV_CRASH     2
#define FLV_NORMAL    3
#define FLV_SPECIAL   4

#define POLLSIZ     400                 /* a poll file                     */

struct dbspollrec {                     /* what a poll file begins with    */
    USHORT zone, net, node, point;
    USHORT time, date;                  /* date 0: every day               */
    CHAR days[10];                      /* "SMTWTFS", '-' for a day off    */
    USHORT tries;
};

INT zonetimeok(UINT now, UINT start, UINT end);
INT validtime(INT flavor, UINT now, UINT start, UINT end,
            INT havezmh, UINT zstart, UINT zend);
INT dbsFlavor(const CHAR *s);
INT dbsWeekDay(UINT date);              /* 0 is Sunday                     */
/* 1 call now, 0 not yet today, -1 not today                                */
INT dbsPollDue(const struct dbspollrec *p, UINT now, UINT date);

/*--- DBSFix / AreaFix requests from downlinks ----------------------------*/

/* DBSMail - FidoNet mailer / tosser for Worldgroup
   (C) Copyright DachshBoard Software
   DBSFIX.H - DBSFix / AreaFix requests from downlinks
*/

#define DBS_FIXREPLY  4000              /* largest reply text              */
#define DBS_UPLSIZ    30

struct dbsfixtext {                     /* reply texts from DBSMAIL.MSG    */
    const CHAR *header, *added, *already, *removed, *notconnected,
             *nonexistent, *forwarded, *trailer, *badpass, *help;
};

struct dbsfixops {                      /* storage, supplied by the host   */
    /* 1 if the area may be given out; uplink = who to ask, may be ""      */
    INT (*allowed)(const CHAR *tag, CHAR *uplink);
    INT (*carried)(const CHAR *tag);    /* do we receive it already?       */
    INT (*connected)(const CHAR *tag, const struct dbsnode *adr);
    INT (*connect)(const CHAR *tag, const struct dbsnode *adr);
    INT (*disconnect)(const CHAR *tag, const struct dbsnode *adr);
    VOID (*askuplink)(const CHAR *tag, const CHAR *uplink);
    /* append the tags the node is connected to, one per line              */
    VOID (*list)(const struct dbsnode *adr, CHAR *out, UINT size);
};

enum dbsfixresult { DBSFIX_DONE, DBSFIX_BADPASS };

INT dbsFix(const CHAR *subject, const CHAR *body, const CHAR *password,
         const struct dbsnode *from, const struct dbsfixtext *text,
         const struct dbsfixops *ops, CHAR *reply);

/*--- file requests: the .REQ file and the folders served -----------------*/

/* DBSMail - FidoNet mailer / tosser for Worldgroup
   (C) Copyright DachshBoard Software
   DBSFREQ.H - file requests: the .REQ file and the folders served
   A request line is "NAME [!password]".  A served folder is "path
   [password]"; one with a password only answers requests giving it.
   Only plain 8.3 names are ever looked up, so a request cannot leave
   the folder.
*/

#define REQNAME   13
#define REQPW     20

INT dbsReqParse(const CHAR *line, CHAR *name, CHAR *pw);
INT dbsReqPath(const CHAR *folder, const CHAR *name, const CHAR *pw,
            CHAR *path, UINT size);     /* 1: this folder may answer */

/*--- file echo .TIC control files (FTS-5006) -----------------------------*/

/* DBSMail - FidoNet mailer / tosser for Worldgroup
   (C) Copyright DachshBoard Software
   DBSTIC.H - file echo .TIC control files (FTS-5006)
*/

#define TICNAME   13
#define TICAREA   36
#define TICDESC  900

struct dbstic {
    CHAR file[TICNAME];                 /* plain 8.3 name                  */
    CHAR area[TICAREA];
    CHAR from[40];
    CHAR pw[24];
    CHAR desc[TICDESC];                 /* lines end with '\r'             */
    CHAR hascrc, hassize, haslong;
    ULONG crc;
    LONG size;
};

VOID dbsTicStart(struct dbstic *t);
VOID dbsTicLine(struct dbstic *t, const CHAR *line);
INT dbsTicDone(struct dbstic *t);       /* 1: it names an area and a file  */
ULONG dbscrc32(ULONG crc, const VOID *p, UINT n);

/*--- formats the old DOS tools handled: AREAS.BBS (DBSAREAS, DBSAREAX ----*/

/* DBSMail - FidoNet mailer / tosser for Worldgroup
   (C) Copyright DachshBoard Software
   DBSTOOL.H - formats the old DOS tools handled: AREAS.BBS (DBSAREAS,
   DBSAREAX), *.MSG netmail (DBSMSG), packet listing (DBSFT)
*/

#define TOOLTAG   64
#define MSGHDR   190                    /* a stored *.MSG header           */

struct dbsstored {
    CHAR from[37], to[37], subject[73], date[21];
    struct dbsnode orig, dest;
    UINT attr;
};

/* one AREAS.BBS line; returns the systems found, 0 if none (or a comment) */
INT dbsAreasLine(const CHAR *line, UINT defzone, CHAR *tag,
              struct dbsnode *list, INT max);
/* hdr is the first MSGHDR bytes; text follows it                          */
VOID dbsStoredHeader(const UCHAR *hdr, UINT zone,
                 struct dbsstored *m);
INT dbsPktList(FILE *in, FILE *out);    /* messages listed, -1 not a packet*/

/*--- turning BBS messages into FidoNet messages --------------------------*/

/* DBSMail - FidoNet mailer / tosser for Worldgroup
   (C) Copyright DachshBoard Software
   DBSEXP.H - turning BBS messages into FidoNet messages
*/

#define DBS_NAMSIZ   36                 /* FTS-0001 to/from, with the NUL  */
#define DBS_SUBSIZ   72

struct dbsoutmsg {
    const CHAR *area;                   /* echo tag, or NULL for netmail   */
    struct dbsnode from, to;            /* "to" is not used for echomail   */
    const CHAR *fromname;
    const CHAR *toname;
    const CHAR *subject;
    const CHAR *text;
    const CHAR *origin;                 /* origin line text                */
    const CHAR *tear;                   /* after "---"; NULL/"" = version  */
    const CHAR *version;
    ULONG serial;                       /* MSGID serial number             */
    UINT attr;
    struct dbsstamp when;
};

INT nodeaddress(const CHAR *s, struct dbsnode *n);
INT dbsParseDest(const CHAR *s, CHAR *name, struct dbsnode *n);
INT isvalfido(const CHAR *s);
UINT dbsCompose(const struct dbsoutmsg *m, CHAR *buf, UINT size,
                UINT *textat);
VOID findrouteaddress(struct dbsnode *hop, const struct dbsnode *dest,
           INT (*find)(const struct dbsnode *pat, struct dbsnode *to));

/*--- reading nodelists and applying nodediffs (FTS-5000) -----------------*/

/* DBSMail - FidoNet mailer / tosser for Worldgroup
   (C) Copyright DachshBoard Software
   DBSNLIST.H - reading nodelists and applying nodediffs (FTS-5000)
*/

#define NL_CM        0x01               /* takes mail at any hour          */
#define NL_ZONE      0x02
#define NL_REGION    0x04
#define NL_HOST      0x08
#define NL_HUB       0x10

#define NL_FIELD     20
#define NL_LINE      1024

struct dbsnoderec {                     /* DBSNODE.DAT record, 70 bytes    */
    USHORT zone, net, node, point;
    UCHAR flags, spare;
    CHAR phone[NL_FIELD];
    CHAR sysop[NL_FIELD];
    CHAR name[NL_FIELD];
};

struct dbsnl {                          /* where we are in a nodelist      */
    UINT zone, net, node;
    UINT want;                          /* only this zone; 0 for all       */
};

VOID dbsNlStart(struct dbsnl *s, UINT want);
INT dbsNlLine(struct dbsnl *s, const CHAR *line, struct dbsnoderec *r);

struct dbsdiff {
    FILE *old, *diff, *out;
    LONG copy, del, add;                /* lines left in this command      */
    USHORT crc, want;
    INT hascrc;
    LONG lines;                         /* lines written                   */
    CHAR line[NL_LINE];
};

/* 0 ready, -1 cannot open or empty, -2 the diff is for another list       */
INT dbsDiffOpen(struct dbsdiff *d, const CHAR *old, const CHAR *diff,
             const CHAR *out);
/* 1 more to do, 0 finished and verified, -1 failed (out is removed)       */
INT dbsDiffStep(struct dbsdiff *d, INT maxlines, const CHAR *out);
VOID dbsDiffClose(struct dbsdiff *d);

#endif
