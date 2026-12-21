/****************************************************************************
 *                                                                          *
 *   DBSMail - FidoNet mailer / tosser for Worldgroup               v2.10d  *
 *                                                                          *
 *   DBSTOSS.H - packets, tossing, forwarding, duplicates, MHS              *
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

#ifndef DBSTOSS_H
#define DBSTOSS_H

#include <stdio.h>

#include "DBSTYPES.H"

/*--- FTS-0001 packet structures and packet reading -----------------------*/

/* DBSMail - FidoNet mailer / tosser for Worldgroup
   (C) Copyright DachshBoard Software
   DBSPKT.H - FTS-0001 packet structures and packet reading
*/

typedef USHORT WIRE16;                  /* 16-bit field in a packet        */

#define DBS_DATESIZ   20
#define DBS_NAMESIZ   36
#define DBS_SUBJSIZ   71                /* one short of FTS-0001's 72      */
#define DBS_TXTBUF    0x4000            /* text area of a message buffer   */
#define DBS_TXTSLACK  0x400             /* kept free for lines added later */
#define DBS_ADRSIZ    30
#define DBS_RAWSIZ    0x6000            /* size of pkt rawtext buffer      */

#pragma pack(1)

struct pktmsghdr {                      /* packed message header           */
    WIRE16 type;                        /* 2, but not stored on reading    */
    WIRE16 orignode;
    WIRE16 destnode;
    WIRE16 orignet;
    WIRE16 destnet;
    WIRE16 attr;
    WIRE16 cost;
};

struct dbsmsg {                         /* one message, unpacked           */
    CHAR date[DBS_DATESIZ];
    CHAR to[DBS_NAMESIZ];
    CHAR from[DBS_NAMESIZ];
    CHAR subj[DBS_SUBJSIZ];
    CHAR text[DBS_TXTBUF];
};

struct dbsaddr {                        /* routing information of a message*/
    WIRE16 unused;
    WIRE16 origzone;
    WIRE16 orignet;
    WIRE16 orignode;
    WIRE16 origpoint;
    WIRE16 destzone;
    WIRE16 destnet;
    WIRE16 destnode;
    WIRE16 destpoint;
    WIRE16 attr;
};

#pragma pack()

struct dbspktin {                       /* state of the packet being read  */
    WIRE16 origzone;                    /* from the packet header          */
    WIRE16 destzone;
    WIRE16 origpoint;
    WIRE16 destpoint;
    INT wrapcol;                        /* wrap text after this column     */
    CHAR *rawtext;                      /* untouched copy of the body      */
    UINT rawlen;
    INT truncated;                      /* 2.10d: the file ended too soon  */
    CHAR origadr[DBS_ADRSIZ];           /* "zone:net/node.point"           */
    CHAR destadr[DBS_ADRSIZ];
};

/* what readnextmessage() found */
#define DBSRD_MESSAGE   0               /* a message is in *msg            */
#define DBSRD_END       1               /* no more messages in the packet  */
#define DBSRD_BAD       2               /* damaged: field or text unending */

VOID v3pkttov2pkt(const struct dbsaddr *adr, struct pktmsghdr *hdr);
INT readnextmessage(FILE *fp, struct dbspktin *pkt, struct pktmsghdr *hdr,
               struct dbsmsg *msg);

/*--- pass-through: packet names, SEEN-BY / PATH, outbound packets --------*/

/* DBSMail - FidoNet mailer / tosser for Worldgroup
   (C) Copyright DachshBoard Software
   DBSFWD.H - pass-through: packet names, SEEN-BY / PATH, outbound packets
*/

#define DBS_PKTNAMSIZ 13
#define DBS_MAXSEEN   400

struct dbsnode {
    USHORT zone, net, node, point;
};

struct dbsstamp {                       /* date of a new packet            */
    INT year, month, day, hour, minute, second; /* month is 1-12       */
};

VOID mailname2(const struct dbsnode *adr, CHAR *name);
INT sbexist(const CHAR *body, INT net, INT node);
LONG dbsSeenByUpdate(const CHAR *body, const struct dbsnode *add, INT nadd,
                 const struct dbsnode *us, CHAR *out, LONG outsize);
INT dbsAppendPacket(const CHAR *path, const struct dbsnode *from,
                const struct dbsnode *to, const struct dbsstamp *when,
                const CHAR *pw, const CHAR *msg, UINT len);

INT filetoaddress(const CHAR *name,struct dbsnode *a);

/*--- duplicate keys and what to do with an incoming message --------------*/

/* DBSMail - FidoNet mailer / tosser for Worldgroup
   (C) Copyright DachshBoard Software
   DBSDUPE.H - duplicate keys and what to do with an incoming message
*/

#define DBS_IDSIZ     35                /* key field of DBSDUPES           */
#define DBS_MAXAKA    13                /* configured addresses            */

enum dbsaction {
    DBS_FORWARD=5,                      /* pass on to other systems        */
    DBS_TOSS=6,                         /* import into the BBS             */
    DBS_AREAFIX                         /* AreaFix request from the link   */
};

struct dbsaka {                         /* one of our own addresses        */
    SHORT net;
    SHORT node;
};

struct dbsmsgid {
    CHAR key[DBS_IDSIZ];                /* what DBSDUPES is searched for   */
    CHAR sender[DBS_IDSIZ];             /* "zone:net/node.point" of sender */
};

USHORT dbscrc16(const VOID *p, UINT n);
VOID removeatcrlf(CHAR *s);
VOID formataddress(CHAR *s);
VOID dbsNetmailSender(const CHAR *rawtext, const struct pktmsghdr *hdr,
                  INT zone, CHAR *out);
VOID dbsMessageId(const CHAR *rawtext, const struct dbsmsg *msg,
              struct dbsmsgid *id);
INT ouraddress(const struct dbsaka *aka, INT n, INT net, INT node);

/*--- turning a packed message into a Worldgroup message ------------------*/

/* DBSMail - FidoNet mailer / tosser for Worldgroup
   (C) Copyright DachshBoard Software
   DBSTOSS.H - turning a packed message into a Worldgroup message
*/

#define DBS_AREASIZ   80
#define DBS_FROMSIZ   256               /* MAXADR                          */
#define DBS_TOSIZ     30
#define DBS_TOPICSIZ  51                /* TPCSIZ                          */
#define DBS_ATTSIZ    13                /* GCMAXFNM                        */
#define DBS_FILSIZ    200

#define ATTR_PRIVATE  0x0001            /* FTS-0001 attribute bits         */
#define ATTR_FILE     0x0010

#define DBS_ATTFLAGS  0x000000C0L       /* FILATT|FILAPV                   */

struct dbsarea {                        /* one echo area                   */
    const CHAR *tag;                    /* FidoNet area tag                */
    const CHAR *forum;                  /* Worldgroup forum name           */
};

struct dbstossctx {
    const struct dbsarea *areas;
    INT nareas;
    const CHAR *prefix;                 /* exporter address prefix (DBSPFX)*/
    const CHAR *origadr;                /* sender's FidoNet address        */
    const CHAR *inbound;                /* inbound file directory          */
};

struct dbsimport {                      /* everything impmsg() needs       */
    INT echo;                           /* 1 = echomail, 0 = netmail       */
    CHAR area[DBS_AREASIZ];             /* name to give getfid()           */
    CHAR from[DBS_FROMSIZ];
    CHAR to[DBS_TOSIZ];
    CHAR topic[DBS_TOPICSIZ];
    CHAR attname[DBS_ATTSIZ];
    LONG flags;
    CHAR filatt[DBS_FILSIZ];
    CHAR *text;                         /* points into the message         */
};

VOID fixmsgtext(CHAR *text);
INT dbsIsArchive(const CHAR *name);
INT dbsPrepareImport(struct dbsmsg *msg, const struct pktmsghdr *hdr,
                 const struct dbstossctx *ctx, struct dbsimport *imp);

/*--- damaged packet handling ---------------------------------------------*/

/* DBSMail - FidoNet mailer / tosser for Worldgroup
   (C) Copyright DachshBoard Software
   DBSBAD.H - damaged packet handling
*/

#define DBS_PEEK      34                /* header plus date of a message   */
#define DBS_PATHSIZ   128
#define DBS_PKTHDR    58                /* FTS-0001 packet header          */

INT dbsResync(FILE *fp, LONG from);
INT dbsKeepMessage(FILE *src, LONG start, LONG end, const CHAR *keep);
INT dbsQuarantine(const CHAR *path, const CHAR *baddir, CHAR *newpath);

/*--- the headers of an MHS (SMF-70) message file -------------------------*/

/* DBSMail - FidoNet mailer / tosser for Worldgroup
   (C) Copyright DachshBoard Software
   DBSMHS.H - the headers of an MHS (SMF-70) message file
*/

struct dbsmhs {
    CHAR to[80];                        /* name, or an echo area tag       */
    CHAR addr[80];                      /* what followed "@", or ""        */
    CHAR from[36];                      /* BBS User-ID if the gateway      */
    CHAR subject[72];                   /*   gave one, else the name       */
    CHAR reply[36];                     /* echo mail: who it is to         */
    CHAR attach[13], attname[13];       /* file beside the message, or ""  */
    const CHAR *body;                   /* after the first empty line      */
};

INT readmhs(const CHAR *text, struct dbsmhs *m); /* 0: no "To:" line   */

#endif
