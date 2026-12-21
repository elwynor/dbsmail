/****************************************************************************
 *                                                                          *
 *   DBSMail - FidoNet mailer / tosser for Worldgroup               v2.10d  *
 *                                                                          *
 *   DBSCALL.C - incoming and outgoing calls                                *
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

#ifdef __BUILDV10MODULE
#define _CRT_NO_POSIX_ERROR_CODES   /* tcpip.h defines these itself */
#endif
#include "gcomm.h"
#include "majorbbs.h"
#ifdef __MSDOS__
#include <phapi.h>
#else
#include "tcpip.h"
#include "dns.h"
#endif
#include "dbsrout.h"
#include "dbstoss.h"
#include "dbsprot.h"
#include "dbsmod.h"
#include "dbsfind.h"
#include "filexfer.h"
#include "gme.h"
#include "DBSCRT.H"

/*--- BinkP over TCP/IP, calling and answering ----------------------------*/

/* Who to call is in DBSCALL.CFG in the server folder, one system per line:
   node       host or IP address    port   minutes
   1:100/1    mail.example.org      24554  60
   A system is called every "minutes" minutes (0 = no schedule), and at once
   when crash mail is waiting for it.  With a schedule of 0 and no crash
   mail it is never called.  The password is the one set for that node.
   Other kinds of line:
   maxin 4               answered calls at once (up to 6)
   maxout 2              calls we make at once (up to 6)
   listen 24554          answer BinkP calls on this port
   insecure 1:100/2      this system may exchange mail with no password
   Without "insecure", mail only moves to or from a system that has a
   password; files from anyone else are held in INBOUND\UNSECURE.
   TCP/IP is looked up when the server starts, so DBSMail still loads on a
   system that does not have it.
*/

#define MAXCALLS    32
#define RETRY      300                  /* seconds after a failed call     */
#define SILENCE    180                  /* seconds without a byte          */
#define TXSIZ     1200
#define RXSIZ     1024
#define MAXPASS      4                  /* work per server cycle           */
#define MAXSIDE      6                  /* sessions each way               */

struct inad { ULONG ip; };

typedef INT (*DIALFN)(struct inad,UINT,UINT,INT *);
typedef INT (*CLOSEFN)(INT);
typedef INT (*IOFN)(INT,CHAR *,INT,INT);
typedef INT (*SOCKFN)(INT,INT,INT);
typedef INT (*BINDFN)(INT,VOID *,INT);
typedef INT (*LISTENFN)(INT,INT);
typedef INT (*ACCEPTFN)(INT,VOID *,INT *);
typedef VOID (*NBFN)(INT);

struct sain {                           /* socket address                  */
    SHORT family;
    USHORT port;
    ULONG addr;
    CHAR zero[8];
};

#define MAXLISTS    4                   /* addresses served in one call    */
#define MAXOPEN    32                   /* "insecure" lines                */

static DIALFN tcpdialp;
static CLOSEFN clssktp;
static IOFN sendp, recvp;
static SOCKFN socketp;
static BINDFN bindp;
static LISTENFN listenp;
static ACCEPTFN acceptp;
static NBFN nonblockp;

/* GALDNS's request block (DNS.H)                                          */
struct dnsq {
    CHAR name[256];
    CHAR *dmnsfx;
    VOID (*callbk)(struct dnsq *q);
    INT status;
    CHAR atm;
    INT atmsec;
    INT numaddr;
    struct inad inaddr[1];
};

typedef INT (*N2AFN)(struct dnsq *);
typedef INT (*FVCFN)(VOID);
typedef VOID (*FREFN)(INT);

static N2AFN dnsn2ap;
static FVCFN dnsfvcp;
static FREFN dnsfrep;
static struct dnsq *dnsq;
static INT dnsunum=-1;                  /* lookup in progress              */

#ifndef __MSDOS__
/* WG 3.x: TCP/IP and DNS are linked in, so these are plain calls where the
   DOS server has them looked up by name when it starts.                   */
static INT
ntdial(struct inad a,UINT port,UINT from,INT *ps)
{
    struct in_addr ia;

    ia.s_addr=a.ip;
    return(tcpdial(ia,port,from,ps));
}

static INT
ntclose(INT skt)
{
    return(clsskt(skt));
}

static INT
ntsend(INT skt,CHAR *buf,INT n,INT flags)
{
    return((INT)send((SOCKET)skt,buf,n,flags));
}

static INT
ntrecv(INT skt,CHAR *buf,INT n,INT flags)
{
    return((INT)recv((SOCKET)skt,buf,n,flags));
}

static INT
ntsocket(INT af,INT type,INT proto)
{
    return((INT)socket(af,type,proto));
}

static INT
ntbind(INT skt,VOID *adr,INT n)
{
    return(bind((SOCKET)skt,(struct sockaddr *)adr,n));
}

static INT
ntlisten(INT skt,INT backlog)
{
    return(listen((SOCKET)skt,backlog));
}

static INT
ntaccept(INT skt,VOID *adr,INT *n)
{
    return((INT)accept((SOCKET)skt,(struct sockaddr *)adr,n));
}

static VOID
ntnonblock(INT skt)
{
    nonblock(skt);
}

static INT
ntn2a(struct dnsq *q)
{
    return(dnsn2a((struct dns *)q));
}

static INT
ntfvc(VOID)
{
    return(dnsfvc());
}

static VOID
ntfre(INT unum)
{
    dnsfre(unum);
}
#endif

#define HOSTSIZ     64

struct target {
    CHAR host[HOSTSIZ];                 /* "" when addr is fixed           */
    struct dbsnode node;
    struct inad addr;
    USHORT port, minutes;
    ULONG next;                         /* next scheduled call             */
    ULONG hold;                         /* no calls before this            */
    ULONG again;                        /* next try for mail or a poll     */
    INT fails;                          /* calls for mail that failed      */
};

struct call {
    INT busy;
    INT slot;                           /* names its temporary file        */
    struct target *t;                   /* NULL when answering             */
    INT skt;
    ULONG last;
    INT ntx, txat;
    INT nq, nrecv, nsent;
    INT open;                           /* q[] index of fp, or -1          */
    INT claimed;                        /* calling: their mail is queued   */
    FILE *fp, *rx;
    CHAR who[40], pw[11];
    CHAR rxtemp[DBS_QPATH], rxname[13];
    CHAR list[MAXLISTS][DBS_QPATH];
    INT nlists;
    GBOOL nosend;                       /* wrong password, accepted       */
    CHAR challenge[33];
    CHAR us[200];
    CHAR tx[TXSIZ], in[RXSIZ];
    struct bink b;
    struct dbsqfile q[DBS_QMAX];
};

static struct target *targets;
static struct target *asking, *ready;   /* being looked up, looked up      */
static INT ntargets;
static struct call *c;                  /* the session being worked on     */
static struct call *calls[2*MAXSIDE];   /* calling first, then answering   */
static INT maxout=2, maxin=4, nslots;
static VOID (*oldcyc)(VOID);
static struct dbsnode *opens;
static INT nopens, lskt=-1;
static USHORT lport;
static USHORT lisprt;                   /* port of lskt                    */
static GBOOL reload;                    /* settings were changed           */
static GBOOL running;                   /* TCP/IP is there                 */

static VOID
flagpath(const struct dbsnode *node, CHAR *path)
{
    CHAR name[DBS_PKTNAMSIZ];

    dbsprintf(path,108,"%.100s\\FLAGS",outbound);
    mkdir(path);
    mailname2(node,name);
    DBSSTRCAT(path,128,"\\");
    DBSSTRCAT(path,128,name);
}

VOID
dbsCrash(const struct dbsnode *hop)     /* crash mail is waiting           */
{
    CHAR path[DBS_QPATH];
    FILE *f;

    flagpath(hop,path);
    if ((f=fopen(path,FOPWB)) != NULL) {
        fclose(f);
    }
}

GBOOL
dbsCrashWaiting(const struct dbsnode *node, GBOOL done) /* done: clear it   */
{
    CHAR path[DBS_QPATH];
    FILE *f;

    flagpath(node,path);
    if (done) {
        unlink(path);
        return(FALSE);
    }
    if ((f=fopen(path,FOPRB)) == NULL) {
        return(FALSE);
    }
    fclose(f);
    return(TRUE);
}

GBOOL
dbsInsecureOk(const struct dbsnode *node)
{
    INT i;

    for (i=0 ; i < nopens ; i++) {
        if (memcmp(&opens[i],node,sizeof(*node)) == 0) {
            return(TRUE);
        }
    }
    return(FALSE);
}

/*--- files, for DBSBINK --------------------------------------------------*/

static INT
outfile(VOID *x,     /* unused (the session is c) */
        INT i,       /* file number */
        CHAR *name,  /* its name out */
        LONG *size,  /* its size out */
        LONG *when)  /* its date out */
{
    FILE *f;

    (VOID)x;
    if (i >= c->nq) {
        return(0);
    }
    DBSSTRCPY(name,strlen(c->q[i].name)+1,c->q[i].name);
    *size=0;
    if (!c->q[i].sent && (f=fopen(c->q[i].path,FOPRB)) != NULL) {
        *size=filelength(fileno(f));
        fclose(f);
    }
    *when=(LONG)time(NULL);
    return(1);
}

static INT
readfile(VOID *x,    /* unused (the session is c) */
         INT i,      /* file number */
         LONG at,    /* offset */
         CHAR *buf,  /* where the data goes */
         INT n)      /* bytes wanted */
{
    (VOID)x;
    if (c->open != i) {
        if (c->fp != NULL) {
            fclose(c->fp);
        }
        c->fp=fopen(c->q[i].path,FOPRB);
        c->open=i;
    }
    if (c->fp == NULL || fseek(c->fp,at,SEEK_SET) != 0) {
        return(0);
    }
    return((INT)fread(buf,1,n,c->fp));
}

static VOID
sentfile(VOID *x,  /* unused (the session is c) */
         INT i)    /* file number */
{
    (VOID)x;
    if (c->open == i && c->fp != NULL) {
        fclose(c->fp);
        c->fp=NULL;
        c->open=-1;
    }
    c->q[i].sent=1;
    c->nsent++;
    dbsTrace(0,0x0100,"Sent",c->q[i].name);
}

static VOID
indir(CHAR *dir)
{
    GBOOL ok=c->b.secure || (c->t != NULL && c->pw[0] == '\0'
                        && dbsInsecureOk(&c->t->node));

    dbsprintf(dir,112,"%.100s%s",inbound,ok ? "" : "\\UNSECURE");
}

static INT
rxbegin(VOID *x,           /* unused (the session is c) */
        const CHAR *name,  /* file name sent */
        LONG size)         /* its size */
{
    CHAR dir[DBS_QPATH];

    (VOID)x;
    (VOID)size;
    dbsRxName(name,c->rxname);
    indir(dir);
    sprintf(c->rxtemp,"%s\\RXBINK%d.TMP",dir,c->slot);
    unlink(c->rxtemp);
    return((c->rx=fopen(c->rxtemp,FOPWB)) != NULL);
}

static INT
rxwrite(VOID *x,          /* unused (the session is c) */
        const CHAR *buf,  /* received data */
        INT n)            /* its length */
{
    (VOID)x;
    return((INT)fwrite(buf,1,n,c->rx) == n);
}

static GBOOL
isrequest(const CHAR *name)
{
    INT n=strlen(name);

    return(n > 4 && sameas((CHAR *)name+n-4,".REQ"));
}

static VOID
answerreq(const CHAR *req)              /* queue what was asked for        */
{
    CHAR list[DBS_QPATH], pktn[DBS_PKTNAMSIZ];

    if (c->b.eobsent && c->t != NULL) { /* too late for this call          */
        mailname2(&c->t->node,pktn);
        sprintf(list,"%.100s\\%s",outbound,pktn);
        dbsRequest(req,list,c->who);
        return;
    }
    sprintf(list,"%.100s\\REQB%02d.TMP",outbound,c->slot);
    unlink(list);
    if (dbsRequest(req,list,c->who) > 0) {
        c->nq+=dbsQueueLoad(list,c->q+c->nq,DBS_QMAX-c->nq);
    }
    unlink(list);
}

static INT
rxend(VOID *x,    /* unused (the session is c) */
      INT whole)  /* TRUE if the file came whole */
{
    CHAR dir[DBS_QPATH], path[DBS_QPATH];

    (VOID)x;
    if (fclose(c->rx) != 0) {
        whole=0;
    }
    c->rx=NULL;
    indir(dir);
    if (whole && dbsRxSave(dir,c->rxtemp,c->rxname,path)) {
        c->nrecv++;
        dbsTrace(0,0x0100,"Received",path);
        if (!c->nosend && isrequest(c->rxname)) {
            answerreq(path);
        }
        return(1);
    }
    unlink(c->rxtemp);
    return(0);
}

static VOID
binknote(VOID *x,           /* unused (the session is c) */
         const CHAR *text)  /* text for the log */
{
    (VOID)x;
    writetolog(c->who,text);
}

static const CHAR *
nextadr(const CHAR *p,         /* address list */
        struct dbsnode *node,  /* next address out */
        GBOOL *ok)             /* TRUE out if it was valid */
{
    CHAR word[40];
    INT n;

    for (n=0 ; *p != '\0' && *p != ' ' ; p++) {
        if (n < sizeof(word)-1) {
            word[n++]=*p;
        }
    }
    word[n]='\0';
    if (strchr(word,'@') != NULL) {
        *strchr(word,'@')='\0';
    }
    while (*p == ' ') {
        p++;
    }
    *ok=(GBOOL)nodeaddress(word,node);
    return(p);
}

static INT
auth(VOID *x,                /* unused (the session is c) */
     const CHAR *addresses,  /* the addresses they gave */
     const CHAR *given)      /* password they gave */
{
    const CHAR *p;
    struct dbsnode node, seen[MAXLISTS];
    CHAR pw[11];
    GBOOL ok, haspw=FALSE, match=FALSE, open=FALSE;
    INT i;

    (VOID)x;
    while (*addresses == ' ') {
        addresses++;
    }
    stzcpy(c->who,addresses,sizeof(c->who));
    if (strchr(c->who,' ') != NULL) {
        *strchr(c->who,' ')='\0';
    }
    for (p=addresses ; *p != '\0' ; ) {
        p=nextadr(p,&node,&ok);
        if (!ok) {
            continue;
        }
        dbsLinkPassword(&node,pw);
        if (pw[0] == '\0') {
            if (dbsInsecureOk(&node)) {
                open=TRUE;
            }
        }
        else {
            haspw=TRUE;
            if (dbsBinkPassOk(pw,c->challenge,given)) {
                match=TRUE;
            }
        }
    }
    c->nosend=FALSE;
    if (haspw && !match) {
        if (c->t != NULL || !dbsTakeBadPw()) {
            writetolog(c->who,"BAD PASSWORD, hanging up");
            return(-1);
        }
        writetolog(c->who,"BAD PASSWORD, accepted: nothing will be sent");
        c->nosend=TRUE;
        return(0);
    }
    for (p=addresses ; *p != '\0' && c->nlists < MAXLISTS ; ) {
        p=nextadr(p,&node,&ok);
        if (!ok) {
            continue;
        }
        dbsLinkPassword(&node,pw);      /* only mail they proved is theirs */
        if (pw[0] == '\0' ? !dbsInsecureOk(&node)
                      : !dbsBinkPassOk(pw,c->challenge,given)) {
            continue;
        }
        for (i=0 ; i < c->nlists ; i++) {
            if (memcmp(&seen[i],&node,sizeof(node)) == 0) {
                break;
            }
        }
        if (i == c->nlists) {
            seen[i]=node;
            dbsQueueNode(c,&node,c->list[i],c->q,&c->nq);
            c->nlists++;
        }
    }
    dbsTrace(0,0x0001,c->who,match ? "Connect (TCP/IP) (BinkP) protected"
                    : "Connect (TCP/IP) (BinkP)");
    return(match || open);
}

static struct binkio fileio={
    outfile,readfile,sentfile,rxbegin,rxwrite,rxend,binknote,auth
};

/*--- one call ------------------------------------------------------------*/

static VOID
endcall(GBOOL good)  /* TRUE if the session ended well */
{
    CHAR line[80];
    struct target *t=c->t;
    INT i;

    if (c->fp != NULL) {
        fclose(c->fp);
        c->fp=NULL;
    }
    if (c->rx != NULL) {
        fclose(c->rx);
        c->rx=NULL;
        unlink(c->rxtemp);
    }
    clssktp(c->skt);
    for (i=0 ; i < c->nlists ; i++) {
        if (c->list[i][0] != '\0') {
            dbsqueueclean(c->list[i],c->q,c->nq);
        }
    }
    dbsQueueFree(c);
    if (c->t != NULL) {
        c->t->fails=good ? 0 : c->t->fails+1;
        dbsCallResult(&c->t->node,good);
    }
    sprintf(line,"Call %s, %d received, %d sent",good ? "complete" : "FAILED",
          c->nrecv,c->nsent);
    writetolog(c->who,line);
    if (t == NULL) {
    }
    else if (good) {
        CHAR path[DBS_QPATH], name[DBS_PKTNAMSIZ];
        FILE *f;

        mailname2(&t->node,name);       /* mail that arrived meanwhile     */
        sprintf(path,"%.100s%s",passdir,name);
        if ((f=fopen(path,FOPRB)) != NULL) {
            fclose(f);
        }
        else {
            flagpath(&t->node,path);
            unlink(path);
        }
    }
    else {
        t->hold=lngtck+RETRY;
    }
    c->busy=0;
}

static VOID
clmcall(VOID)                           /* take the mail for who we called */
{
    c->claimed=1;
    if (c->pw[0] != '\0' || dbsInsecureOk(&c->t->node)) {
        dbsQueueNode(c,&c->t->node,c->list[0],c->q,&c->nq);
        c->nlists=1;
    }
}

static VOID
run(VOID)                               /* move what can be moved          */
{
    INT pass, n, moved;

    for (pass=0 ; pass < MAXPASS ; pass++) {
        moved=0;
        if (c->txat == c->ntx) {
            c->ntx=dbsBinkOutput(&c->b,c->tx,TXSIZ);
            c->txat=0;
        }
        if (c->txat < c->ntx) {
            n=sendp(c->skt,c->tx+c->txat,c->ntx-c->txat,0);
            if (n > 0) {
                c->txat+=n;
                moved=1;
            }
        }
        n=recvp(c->skt,c->in,RXSIZ,0);
        if (n > 0) {
            if (c->t != NULL && !c->claimed) {
                clmcall();              /* only now that they answered     */
            }
            dbsBinkInput(&c->b,c->in,n);
            moved=1;
        }
        if (moved) {
            c->last=lngtck;
        }
        if (c->b.state != BINK_RUNNING && c->txat == c->ntx
         && c->b.nctl == 0) {           /* last words have gone            */
            endcall(c->b.state == BINK_DONE);
            return;
        }
        if (n == 0) {                   /* they closed; had we finished?   */
            endcall(c->b.eobsent && c->b.eobgot && c->b.waiting == 0
                  && !c->b.rxopen);
            return;
        }
        if (!moved) {
            break;
        }
    }
    if (lngtck-c->last > SILENCE) {
        writetolog(c->who,"No answer");
        endcall(FALSE);
    }
}

static VOID
newcall(INT slot)                       /* a clean session in this slot    */
{
    INT i, n;

    c=calls[slot];
    setmem(c,sizeof(struct call),0);
    c->slot=slot;
    c->open=-1;
    c->skt=-1;
    c->last=lngtck;
    for (i=0,n=0 ; i < nouradr && n < sizeof(c->us)-30 ; i++) {
        n+=dbsputf(c->us+n,"%s%u:%u/%u",n ? " " : "",ouradr[i].zone,
                 ouradr[i].net,ouradr[i].node);
    }
}

static INT
freeslot(INT first, INT n)              /* -1 when all are busy            */
{
    INT i;

    for (i=first ; i < first+n ; i++) {
        if (!calls[i]->busy) {
            return(i);
        }
    }
    return(-1);
}

static GBOOL
talking(const struct target *t)         /* a session with them already?    */
{
    INT i;

    for (i=0 ; i < maxout ; i++) {
        if (calls[i]->busy && calls[i]->t == t) {
            return(TRUE);
        }
    }
    return(isonline(&t->node));
}

static VOID
dial(struct target *t)
{
    INT rc, slot=freeslot(0,maxout);

    if (slot < 0 || talking(t)) {
        t->hold=lngtck+30;
        t->next=lngtck;
        return;
    }
    newcall(slot);
    sprintf(c->who,"%u:%u/%u.%u",t->node.zone,t->node.net,t->node.node,
          t->node.point);
    rc=tcpdialp(t->addr,(UINT)((t->port<<8)|(t->port>>8)),0,&c->skt);
    if (rc < 0) {
        writetolog(c->who,"Cannot open a connection");
        t->hold=lngtck+RETRY;
        t->fails++;
        dbsCallResult(&t->node,FALSE);
        return;
    }
    c->busy=1;
    c->t=t;
    dbsLinkPassword(&t->node,c->pw);
    dbsBinkStart(&c->b,&fileio,NULL,c->us,c->pw,bbsttl,VERSION);
    dbsTrace(0,0x0001,c->who,"Calling (TCP/IP) (BinkP)");
}

static VOID
anscall(VOID)                           /* is anyone calling us?           */
{
    struct sain from;
    CHAR seed[48];
    INT skt, len=sizeof(from), slot=freeslot(maxout,maxin);

    if (slot < 0 || (skt=acceptp(lskt,&from,&len)) < 0) {
        return;                         /* a full house waits its turn     */
    }
    newcall(slot);
    c->busy=1;
    c->skt=skt;
    nonblockp(skt);
    strcpy(c->who,"BinkP call");
    sprintf(seed,"%lu.%lu.%lu",(ULONG)time(NULL),lngtck,dbsSerial());
    dbsCramMd5(seed,"4442534d61696c",c->challenge);
    dbsBinkAnswer(&c->b,&fileio,NULL,c->us,c->challenge,bbsttl,VERSION);
}

static VOID
looked(struct dnsq *q)                  /* GALDNS has an answer            */
{
    struct target *t=asking;

    dnsfrep(dnsunum);
    dnsunum=-1;
    asking=NULL;
    if (t == NULL) {
        return;
    }
    if (q->status >= 0) {
        t->addr=q->inaddr[0];
        ready=t;
    }
    else {
        writetolog("Cannot find host",t->host);
        t->hold=lngtck+RETRY;
        t->fails++;
        dbsCallResult(&t->node,FALSE);
    }
}

#ifdef __MSDOS__
static PFN
find(HMODULE h,   /* the module */
     CHAR *name)  /* function name */
{
    PFN p;

    return(DosGetProcAddr(h,name,&p) == 0 ? p : NULL);
}

static VOID
finddns(VOID)                           /* it may load after we start      */
{
    HMODULE dns;

    if (dnsn2ap != NULL || DosGetModHandle("GALDNS",&dns) != 0) {
        return;
    }
    dnsfvcp=(FVCFN)find(dns,"_dnsfvc");
    dnsfrep=(FREFN)find(dns,"_dnsfre");
    if (dnsfvcp != NULL && dnsfrep != NULL) {
        dnsn2ap=(N2AFN)find(dns,"_dnsn2a");
    }
}
#else
#define finddns()                       /* linked in                       */
#endif

static VOID
lookup(struct target *t)
{
    INT save=usrnum, unum;

    if (dnsunum >= 0) {
        return;                         /* one at a time                   */
    }
    finddns();
    if (dnsn2ap == NULL) {
        writetolog("No DNS module for host",t->host);
        t->hold=lngtck+3600;
        return;
    }
    if ((unum=dnsfvcp()) < 0) {
        return;
    }
    setmem(dnsq,sizeof(struct dnsq),0);
    strcpy(dnsq->name,t->host);
    dnsq->callbk=looked;
    dnsq->numaddr=1;
    dnsunum=unum;
    asking=t;
    usrnum=unum;
    dnsn2ap(dnsq);                      /* may call looked() at once       */
    usrnum=save;
}

VOID
dbsCallSoon(const struct dbsnode *node) /* a poll was asked for            */
{
    INT i;

    for (i=0 ; i < ntargets ; i++) {
        if (memcmp(&targets[i].node,node,sizeof(*node)) == 0) {
            targets[i].again=0;
        }
    }
}

GBOOL
dbsCanCall(const struct dbsnode *node)  /* do we know how to reach them?   */
{
    INT i;

    for (i=0 ; i < ntargets ; i++) {
        if (memcmp(&targets[i].node,node,sizeof(*node)) == 0) {
            return(TRUE);
        }
    }
    return(FALSE);
}

static VOID
nextcall(VOID)
{
    CHAR path[DBS_QPATH];
    FILE *f;
    INT i;
    struct target *t;

    if (ready != NULL) {
        t=ready;
        ready=NULL;
        dial(t);
        return;
    }
    if (asking != NULL || freeslot(0,maxout) < 0) {
        return;
    }
    for (i=0 ; i < ntargets ; i++) {
        t=&targets[i];
        if (lngtck < t->hold || talking(t)) {
            continue;
        }
        flagpath(&t->node,path);
        f=fopen(path,FOPRB);
        if (f != NULL) {
            fclose(f);
        }
        else if (t->minutes != 0 && lngtck >= t->next) {
            ;
        }
        else {
            INT reason, limit=0;

            if (lngtck < t->again) {
                continue;
            }
            reason=dbsCallReason(&t->node,&limit);
            if (reason == 0) {
                t->again=lngtck+30;     /* look again soon                 */
                t->fails=0;
                continue;
            }
            if (limit != 0 && t->fails >= limit) {
                t->again=lngtck+30;     /* until the window closes         */
                continue;
            }
            t->again=lngtck+dbsAutoPoll();
        }
        t->next=lngtck+t->minutes*60L;
        t->hold=lngtck+30;
        if (t->host[0] != '\0') {
            lookup(t);
        }
        else {
            dial(t);
        }
        break;
    }
}

static VOID listenon(USHORT port);

static VOID config(VOID);

static VOID
slots(VOID)                             /* memory for each session         */
{
    INT i;

    nslots=maxout+maxin;
    for (i=0 ; i < nslots ; i++) {
        if (calls[i] == NULL) {
            calls[i]=(struct call *)alczer(sizeof(struct call));
        }
    }
}

static VOID
apply(VOID)                             /* read the changed settings       */
{
    INT i;

    if (asking != NULL) {
        return;
    }
    for (i=0 ; i < nslots ; i++) {
        if (calls[i]->busy) {
            return;
        }
    }
    ready=NULL;
    ntargets=nopens=0;
    lport=0;
    maxout=2;
    maxin=4;
    setmem(targets,MAXCALLS*sizeof(struct target),0);
    config();
    slots();
    if (lskt >= 0 && lport != lisprt) {
        clssktp(lskt);
        lskt=-1;
    }
    if (lskt >= 0) {
        lport=0;
    }
    reload=FALSE;
}

static VOID
callrun(VOID)
{
    if (reload) {
        apply();
    }
    if (reload) {                       /* waiting for the calls to end    */
        rtkick(1,callrun);
        return;
    }
    if (lport != 0 && lskt < 0) {       /* once TCP/IP has started         */
        lisprt=lport;
        listenon(lport);
        lport=0;
    }
    nextcall();
    if (lskt >= 0) {
        anscall();
    }
    rtkick(1,callrun);
}

static VOID
cycle(VOID)                             /* every pass of the server's loop */
{
    INT i;

    for (i=0 ; i < nslots ; i++) {
        if (calls[i]->busy) {
            c=calls[i];
            run();
        }
    }
    (*oldcyc)();
}

static VOID
listenon(USHORT port)
{
    struct sain us;

    setmem(&us,sizeof(us),0);
    us.family=2;                        /* AF_INET                         */
    us.port=(USHORT)((port<<8)|(port>>8));
    if ((lskt=socketp(2,1,0)) < 0) {
        return;
    }
    if (bindp(lskt,&us,sizeof(us)) < 0 || listenp(lskt,3) < 0) {
        clssktp(lskt);
        lskt=-1;
        shocst("DBSMail","Cannot listen for BinkP calls");
        return;
    }
    nonblockp(lskt);
}

static ULONG
dotted(const CHAR *ip)                  /* network byte order, or ~0       */
{
    UINT a, b, cc, d;
    CHAR extra;

    if (sscanf(ip,"%u.%u.%u.%u%c",&a,&b,&cc,&d,DBSCHR(&extra)) != 4
     || a > 255 || b > 255 || cc > 255 || d > 255) {
        return(0xFFFFFFFFL);
    }
    return((ULONG)a|((ULONG)b<<8)|((ULONG)cc<<16)|((ULONG)d<<24));
}

static VOID
setting(CHAR *line)                     /* one line, in DBSCALL.CFG form   */
{
    CHAR node[40], ip[HOSTSIZ];
    UINT port, minutes;
    struct target *t;

    port=24554;
    minutes=0;
    if (sscanf(line,"%39s %63s %u %u",
               DBSBUF(node),DBSBUF(ip),&port,&minutes) < 2) {
        return;
    }
    if (sameas(node,"listen")) {
        lport=(USHORT)atoi(ip);
        return;
    }
    if (sameas(node,"maxin") || sameas(node,"maxout")) {
        port=(UINT)atoi(ip);
        if (port >= 1 && port <= MAXSIDE) {
            *(sameas(node,"maxin") ? &maxin : &maxout)=port;
        }
        return;
    }
    if (sameas(node,"insecure")) {
        if (nopens < MAXOPEN && nodeaddress(ip,&opens[nopens])) {
            nopens++;
        }
        return;
    }
    if (ntargets >= MAXCALLS) {
        return;
    }
    t=&targets[ntargets];
    t->addr.ip=dotted(ip);
    if (t->addr.ip == 0xFFFFFFFFL) {
        stzcpy(t->host,ip,HOSTSIZ);
    }
    if (!nodeaddress(node,&t->node)) {
        return;
    }
    t->port=(USHORT)port;
    t->minutes=(USHORT)minutes;
    t->hold=60;                         /* let the server settle first     */
    ntargets++;
}

static GBOOL
nextsetting(CHAR *name, INT *kind, CHAR *line) /* walk the calling records   */
{
    static const CHAR *words[]={"LISTEN","MAXIN","MAXOUT"};
    CHAR value[SETVSZ];

    for ( ; *kind < 3 ; (*kind)++) {
        if (dbsSetGet(words[*kind],value)) {
            dbsputf(line,"%s %.80s",words[*kind],value);
            (*kind)++;
            return(TRUE);
        }
    }
    if (*kind == 3) {
        if (dbsSetNext("CALL ",name,value)) {
            dbsputf(line,"%.40s %.80s",name+5,value);
            return(TRUE);
        }
        *name='\0';
        (*kind)++;
    }
    if (dbsSetNext("OPEN ",name,value)) {
        dbsputf(line,"insecure %.40s",name+5);
        return(TRUE);
    }
    return(FALSE);
}

static VOID
config(VOID)
{
    CHAR name[SETNSZ], line[140];
    INT kind=0;

    name[0]='\0';
    while (nextsetting(name,&kind,line)) {
        setting(line);
    }
}

static VOID
import(VOID)                            /* take in an old DBSCALL.CFG      */
{
    CHAR line[160], a[40], b[HOSTSIZ], entry[SETVSZ];
    struct dbsnode node;
    UINT port, minutes;
    FILE *f;

    if ((f=fopen("DBSCALL.CFG",FOPRA)) == NULL) {
        return;
    }
    while (fgets(line,sizeof(line),f) != NULL) {
        port=24554;
        minutes=0;
        if (line[0] == ';'
         || sscanf(line,"%39s %63s %u %u",
                   DBSBUF(a),DBSBUF(b),&port,&minutes) < 2) {
            continue;
        }
        if (sameas(a,"listen") || sameas(a,"maxin") || sameas(a,"maxout")) {
            strupr(a);
            dbsSetPut(a,b);
        }
        else if (sameas(a,"insecure") && nodeaddress(b,&node)) {
            dbsCfgChange("insecure",&node,"insecure");
        }
        else if (nodeaddress(a,&node)) {
            sprintf(entry,"x %.63s %u %u",b,port,minutes);
            dbsCfgChange(NULL,&node,entry);
        }
        else {
            writetolog("Bad line in DBSCALL.CFG",line);
        }
    }
    fclose(f);
    unlink("DBSCALL.OLD");
    rename("DBSCALL.CFG","DBSCALL.OLD");
}

VOID
dbsCallStatus(FILE *f, const CHAR *line) /* ONLINEBG: what, who        */
{
    INT i;

    for (i=0 ; running && i < nslots ; i++) {
        if (calls[i]->busy) {
            fprintf(f,line,calls[i]->t != NULL ? "BinkP out" : "BinkP in",
                  calls[i]->who);
            fprintf(f,"     %d received, %d sent\n",calls[i]->nrecv,
                  calls[i]->nsent);
        }
    }
    if (running) {
        fprintf(f,"BinkP: %s, up to %d in and %d out.\n",
              lskt >= 0 ? "answering" : "not answering",maxin,maxout);
    }
    else {
        fprintf(f,"BinkP: off (no TCP/IP).\n");
    }
    if (reload) {
        fprintf(f,"Changed settings apply when the current calls end.\n");
    }
}

VOID
dbsCallSoonAll(VOID)
{
    INT i;

    for (i=0 ; i < ntargets ; i++) {
        targets[i].again=0;
    }
}

VOID
dbsCfgList(FILE *f)
{
    CHAR name[SETNSZ], line[140];
    INT kind=0, n=0;

    fprintf(f,CLRTXT "\nCalling settings (system: host port minutes):\n");
    name[0]='\0';
    while (nextsetting(name,&kind,line)) {
        fprintf(f,CLRSET "  %s\n",line);
        n++;
    }
    if (n == 0) {
        fprintf(f,CLRWRN "  none yet\n");
    }
}

/* word NULL: a system's own entry "address host port minutes";
   "insecure": the system's no-password mark; else listen, maxin, maxout   */
GBOOL
dbsCfgChange(const CHAR *word,            /* NULL, "insecure" or a setting */
             const struct dbsnode *node,  /* system, or NULL */
             const CHAR *entry)           /* new value, or "" to remove it */
{
    CHAR name[SETNSZ];
    const CHAR *value=entry;
    GBOOL ok;

    if (node == NULL) {
        stzcpy(name,word,SETNSZ);
        strupr(name);
    }
    else {
        sprintf(name,"%s %u:%u/%u.%u",word == NULL ? "CALL" : "OPEN",
              node->zone,node->net,node->node,node->point);
    }
    if (value != NULL) {                /* past the first word             */
        while (*value != '\0' && *value != ' ') {
            value++;
        }
        while (*value == ' ') {
            value++;
        }
    }
    ok=dbsSetPut(name,value);
    if (ok && running) {
        reload=TRUE;
    }
    return(ok);
}

VOID
dbsCallInit(VOID)
{
#ifdef __MSDOS__
    HMODULE tcp, kern;
#endif

    targets=(struct target *)alczer(MAXCALLS*sizeof(struct target));
    opens=(struct dbsnode *)alczer(MAXOPEN*sizeof(struct dbsnode));
    import();
    config();
#ifndef __MSDOS__
    tcpdialp=ntdial;
    clssktp=ntclose;
    sendp=ntsend;
    recvp=ntrecv;
    socketp=ntsocket;
    bindp=ntbind;
    listenp=ntlisten;
    acceptp=ntaccept;
    nonblockp=ntnonblock;
    dnsn2ap=ntn2a;
    dnsfvcp=ntfvc;
    dnsfrep=ntfre;
#else
    if (DosGetModHandle("GALTCPIP",&tcp) != 0
     || DosGetModHandle("GALHPAC",&kern) != 0) {
        shocst("DBSMail","No TCP/IP: BinkP is off");
        return;
    }
    tcpdialp=(DIALFN)find(tcp,"_tcpdial");
    clssktp=(CLOSEFN)find(tcp,"_clsskt");
    sendp=(IOFN)find(kern,"_gal_send");
    recvp=(IOFN)find(kern,"_gal_recv");
    socketp=(SOCKFN)find(kern,"_gal_socket");
    bindp=(BINDFN)find(kern,"_gal_bind");
    listenp=(LISTENFN)find(kern,"_gal_listen");
    acceptp=(ACCEPTFN)find(kern,"_gal_accept");
    nonblockp=(NBFN)find(kern,"_nonblocking");
    if (tcpdialp == NULL || clssktp == NULL || sendp == NULL || recvp == NULL
     || socketp == NULL || bindp == NULL || listenp == NULL
     || acceptp == NULL || nonblockp == NULL) {
        shocst("DBSMail","TCP/IP not usable: DBSCALL.CFG ignored");
        return;
    }
#endif
    dnsq=(struct dnsq *)alczer(sizeof(struct dnsq));
    slots();
    running=TRUE;
    c=calls[0];
    oldcyc=syscyc;
    syscyc=cycle;
    rtkick(5,callrun);
}

/*--- mail sessions on a channel (from emsisence, takecall, ---------------*/

/* We also place calls on modem and serial lines (DIAL ON): the caller
   dials, finds out which handshake the other end speaks, sends first.
   An incoming mailer is recognised before logon.  The handshake is run
   here; the files move through the server's own Zmodem.  The caller sends
   first, then we send.
*/

#define MAILSG01  111                   /* 15 pairs: first channel, count  */
#define NGROUPS    15
#define SNIFSIZ    24
#define MAXLISTS    4                   /* addresses served in one call    */
#define IDLEMAX  1200                   /* seconds without progress        */

enum { SHAKE, RECEIVE, SEND, SENDING, HANGUP, FTSRX, FTSTX, EMPTY,
      DIALING, SENSE };
enum { K_EMSI, K_YOOHOO, K_FTS };

struct session {
    SHORT stage;
    SHORT nosend;                       /* wrong password, accepted       */
    SHORT traced;                       /* stage last logged, plus 1       */
    SHORT kind;
    SHORT empty;                        /* seconds into an empty batch     */
    CHAR tail[4];
    struct yoo y;
    struct yoohello yus;
    struct xm x;
    CHAR pktname[13];                   /* FTS-0001: the caller's packet   */
    SHORT secure;                       /* password matched                */
    SHORT asked;                        /* they sent a file request        */
    SHORT begun;
    SHORT calling, good;                /* we dialed; the call worked      */
    SHORT sensed;                       /* tries at finding a handshake    */
    CHAR text[32];                      /* what the modem or far end says  */
    struct dbsnode dialed;
    ULONG started, last, progress;
    INT nrecv, nsent;
    INT cur, nq, nlists;
    CHAR who[40];
    CHAR rxtemp[DBS_QPATH], rxname[13];
    FILE *rxfp;
    struct emsiinfo us;
    struct emsi e;
    CHAR list[MAXLISTS][DBS_QPATH];
    struct dbsqfile q[DBS_QMAX];
};

static struct session **sess;           /* per channel, NULL if not mail   */
static struct session **pool;           /* memory, kept once allocated     */
static CHAR *sniff;
static INT mailstt;
static INT grpfirst[NGROUPS], grpcount[NGROUPS];
static CHAR *emsiout;

static GBOOL dbsinp(VOID);
static VOID dbsstat(VOID);
static VOID dbshup(VOID);
static VOID linepoll(VOID);
static VOID dialdone(const struct session *s);

static struct module dbsmodule={
    "",
    NULL,
    dbsinp,
    dbsstat,
    NULL,
    NULL,
    dbshup,
    NULL,
    NULL,
    NULL
};

static VOID
dbsinputstart(VOID)                     /* eight bits, no echo             */
{
    btuech(usrnum,0);
    btupbc(usrnum,0);
    btuxnf(usrnum,0,19);
    btumil(usrnum,0);
    btutrg(usrnum,INPSIZ-1);
}

static VOID
clmline(VOID)                           /* the channel is the mailer's     */
{
    usrptr->state=mailstt;
    usrptr->substt=0;
    usrptr->flags|=NOINJO|NOGLOB;
    usrptr->usrcls=BBSPRV;              /* else no protocols are offered   */
    dbsinputstart();
}

static VOID
takeline(VOID)                          /* raw bytes, nothing from the BBS */
{
    clmline();
    begin_polling(usrnum,linepoll);
}

static VOID
received(const CHAR *path)              /* name and size, level 256        */
{
    CHAR line[DBS_QPATH+24];
    FILE *f;
    LONG size=0;

    if ((f=fopen(path,FOPRB)) != NULL) {
        fseek(f,0L,SEEK_END);
        size=ftell(f);
        fclose(f);
    }
    sprintf(line,"%.100s (%ld bytes)",path,size);
    dbsTrace(0,0x0100,"Received",line);
}

static const CHAR *stages[]={"handshake","receiving","sending","sending",
                       "hanging up","receiving","sending","sending",
                       "dialing","connected"};

/*
 * endsession - forget the session
 */
static VOID
endsession(VOID)
{
    struct session *s=sess[usrnum];
    CHAR line[80];
    INT i;

    if (s == NULL) {
        return;
    }
    sess[usrnum]=NULL;
    if (s->rxfp != NULL) {
        fclose(s->rxfp);
        s->rxfp=NULL;
        unlink(s->rxtemp);
    }
    for (i=0 ; i < s->nlists ; i++) {
        dbsqueueclean(s->list[i],s->q,s->nq);
    }
    if (s->stage != SHAKE) {
        sprintf(line,"Disconnected, %d received, %d sent",s->nrecv,s->nsent);
        writetolog(s->who,line);
    }
    shocst("DBSMail","Channel %02x awaiting incoming call",channel[usrnum]);
    dbsQueueFree(s);
    if (s->calling) {
        dialdone(s);
    }
}

static VOID
hangup(struct session *s)               /* once the output has gone        */
{
    s->stage=HANGUP;
    s->last=lngtck;
}

/*
 * sentall - we have no more to send
 */
static VOID
sentall(struct session *s)
{
    if (s->calling) {
        s->stage=RECEIVE;
        s->last=lngtck;
    }
    else {
        hangup(s);
    }
}

static VOID
linkpw(struct session *s,           /* the session */
       const struct dbsnode *node,  /* the system */
       CHAR *pw)                    /* its password out (11 bytes) */
{
    dbsLinkPassword(node,pw);
    if (s->kind != K_EMSI) {
        pw[8]='\0';
    }
}

static VOID
identify(struct session *s)             /* who called, and may they?       */
{
    CHAR word[40], pw[11];
    const CHAR *p=s->e.them.addresses;
    struct dbsnode node;
    INT n, haspw=0, match=0, open=0, right=0;

    if (s->calling && s->e.them.password[0] == '\0') {
        linkpw(s,&s->dialed,pw);        /* we know who we dialed           */
        stzcpy(s->e.them.password,pw,sizeof(s->e.them.password));
    }
    s->who[0]='\0';
    while (*p != '\0') {
        for (n=0 ; *p != '\0' && *p != ' ' && *p != '@' ; p++) {
            if (n < sizeof(word)-1) {
                word[n++]=*p;
            }
        }
        word[n]='\0';
        while (*p != '\0' && *p != ' ') {
            p++;                        /* the domain                      */
        }
        while (*p == ' ') {
            p++;
        }
        if (!nodeaddress(word,&node)) {
            continue;
        }
        if (s->who[0] == '\0') {
            stzcpy(s->who,word,sizeof(s->who));
        }
        if (s->calling && memcmp(&node,&s->dialed,sizeof(node)) == 0) {
            right=1;
        }
        linkpw(s,&node,pw);
        if (pw[0] == '\0' && dbsInsecureOk(&node)) {
            open=1;
        }
        if (pw[0] != '\0') {
            haspw=1;
            if (sameas(pw,s->e.them.password)) {
                match=1;
            }
        }
    }
    s->secure=match || open;
    if (s->who[0] == '\0') {
        writetolog("Mail call","No usable address, hanging up");
        hangup(s);
    }
    else if (haspw && !match && (s->calling || !dbsTakeBadPw())) {
        writetolog(s->who,"BAD PASSWORD, hanging up");
        hangup(s);
    }
    else if (s->calling && !right) {
        writetolog(s->who,"Not the system we dialed, hanging up");
        hangup(s);
    }
    else {
        if (haspw && !match) {          /* BADPASS ACCEPT                  */
            writetolog(s->who,"BAD PASSWORD, accepted: nothing will be sent");
            s->secure=0;
            s->nosend=1;
        }
        sprintf(word,"Connect (DIAL-%s) (%s)%s",s->calling ? "OUT" : "IN",
              s->kind == K_EMSI ? "EMSI" :
              s->kind == K_YOOHOO ? "YOOHOO" : "FTS-0001",
              match ? " protected" : "");
        dbsTrace(0,0x0001,s->who,word);
        if (s->kind == K_EMSI && dbsTracing(1,0x0020)) {
            writetolog("Their mailer",s->e.them.mailer);
            writetolog("Their Sysop",s->e.them.sysop);
        }
        if (s->kind == K_YOOHOO) {
            dbsTrace(1,0x0040,"YooHoo from",s->e.them.addresses);
        }
        s->stage=s->calling ? SEND : RECEIVE;
    }
}

#define MAXHELD    48                   /* systems in session at once      */

static struct { struct dbsnode node; const VOID *owner; } held[MAXHELD];

static INT
holder(const struct dbsnode *node)
{
    INT i;

    for (i=0 ; i < MAXHELD ; i++) {
        if (held[i].owner != NULL
         && memcmp(&held[i].node,node,sizeof(*node)) == 0) {
            return(i);
        }
    }
    return(-1);
}

GBOOL
isonline(const struct dbsnode *node)
{
    return(holder(node) >= 0);
}

VOID
dbsQueueFree(const VOID *owner)
{
    INT i;

    for (i=0 ; i < MAXHELD ; i++) {
        if (held[i].owner == owner) {
            held[i].owner=NULL;
        }
    }
}

static GBOOL
hold(const VOID *owner,           /* session claiming the system */
     const struct dbsnode *node)  /* the system */
{
    INT i=holder(node);

    if (i >= 0) {
        return(held[i].owner == owner);
    }
    for (i=0 ; i < MAXHELD ; i++) {
        if (held[i].owner == NULL) {
            held[i].owner=owner;
            held[i].node=*node;
            return(TRUE);
        }
    }
    return(FALSE);
}


/*
 * dbsQueueNode - add what is waiting for a node
 */
VOID
dbsQueueNode(const VOID *owner,
             const struct dbsnode *node,
             CHAR *list,                /* gets the list file's path */
             struct dbsqfile *q,
             INT *nq)
{
    CHAR name[DBS_PKTNAMSIZ];
    CHAR packet[DBS_QPATH], stage[DBS_QPATH];

    list[0]='\0';
    if (!hold(owner,node)) {
        sprintf(packet,"%u:%u/%u.%u",node->zone,node->net,node->node,
              node->point);
        writetolog("Another session has the mail for",packet);
        return;
    }
    sprintf(stage,"%.100s\\STAGE",outpkts);
    mkdir(stage);
    strcat(stage,"\\");
    mailname2(node,name);
    sprintf(packet,"%.100s%s",passdir,name);
    dbsputf(list,"%.100s\\%s",outbound,name);
    if (dbsQueueStage(packet,stage,list,dbsSerial()) < 0) {
        writetolog("Could not queue",packet);
    }
    *nq+=dbsQueueLoad(list,q+*nq,DBS_QMAX-*nq);
}

static VOID
reqlist(CHAR *list)                     /* files this caller asked for     */
{
    dbsputf(list,"%.100s\\REQL%04X.TMP",outbound,usrnum);
}

static VOID
askedfor(struct session *s,  /* the session */
         const CHAR *path)   /* received file */
{
    CHAR list[DBS_QPATH];
    INT n=strlen(path);

    if (s->nosend || n < 5 || !sameas((CHAR *)path+n-4,".REQ")) {
        return;
    }
    reqlist(list);
    if (!s->asked) {
        unlink(list);                   /* left by an earlier session      */
        s->asked=1;
    }
    dbsRequest(path,list,s->who);
}

static VOID
queueup(struct session *s)              /* what is waiting for them        */
{
    CHAR word[40], pw[11];
    const CHAR *p=s->e.them.addresses;
    struct dbsnode node, seen[MAXLISTS];
    INT n;

    CHAR codes[40];
    INT left=MAXLISTS;

    stzcpy(codes,s->e.them.link,sizeof(codes));
    strupr(codes);
    if (s->nosend) {
        left=0;
    }
    else if (s->kind == K_EMSI) {
        if (strstr(codes,"NPU") != NULL) { /* no pickup wanted        */
            left=0;
        }
        else if (strstr(codes,"PUP") != NULL) { /* first address only      */
            left=1;
        }
    }
    while (*p != '\0' && s->nlists < MAXLISTS && left > 0) {
        for (n=0 ; *p != '\0' && *p != ' ' && *p != '@' ; p++) {
            if (n < sizeof(word)-1) {
                word[n++]=*p;
            }
        }
        word[n]='\0';
        while (*p != '\0' && *p != ' ') {
            p++;                        /* the domain                      */
        }
        while (*p == ' ') {
            p++;
        }
        if (!nodeaddress(word,&node)) {
            continue;
        }
        left--;
        linkpw(s,&node,pw);             /* only mail they proved is theirs */
        if (pw[0] == '\0' ? !dbsInsecureOk(&node)
                      : !sameas(pw,s->e.them.password)) {
            continue;
        }
        for (n=0 ; n < s->nlists ; n++) {
            if (memcmp(&seen[n],&node,sizeof(node)) == 0) {
                break;
            }
        }
        if (n < s->nlists) {
            continue;
        }
        seen[s->nlists]=node;
        n=s->nq;
        dbsQueueNode(s,&node,s->list[s->nlists],s->q,&s->nq);
        for ( ; n < s->nq ; n++) {
            dbsTrace(0,0x0100,"Waiting to go",s->q[n].path);
        }
        s->nlists++;
    }
    if (s->asked) {
        CHAR list[DBS_QPATH];

        reqlist(list);
        s->nq+=dbsQueueLoad(list,s->q+s->nq,DBS_QMAX-s->nq);
        unlink(list);
        s->asked=0;
    }
}

VOID
dbsRxName(const CHAR *from, CHAR *name) /* a plain 8.3 name                */
{
    const CHAR *p;
    INT n=0, dot=0, ext=0;

    for (p=from ; *p != '\0' ; p++) {
        if (*p == '\\' || *p == '/' || *p == ':') {
            from=p+1;
        }
    }
    for (p=from ; *p != '\0' && n < 12 ; p++) {
        if (*p == '.') {
            if (dot || n == 0) {
                continue;
            }
            dot=1;
            name[n++]='.';
        }
        else if ((UCHAR)*p > ' ' && (UCHAR)*p < 127
             && strchr("\"*+,;<=>?[]|",*p) == NULL
             && (dot ? ext++ < 3 : n < 8)) {
            name[n++]=*p;
        }
    }
    name[n]='\0';
    if (n == 0) {
        DBSCOPY(name,"NONAME.DAT");
    }
}


/*
 * dbsRxSave - never writes over another file
 */
GBOOL
dbsRxSave(const CHAR *dir,
          const CHAR *temp,
          const CHAR *name,
          CHAR *path)                   /* gets the name used */
{
    const CHAR *dot;
    FILE *f;
    INT i;

    dbsputf(path,"%.100s\\%s",dir,name);
    for (i=0 ; i < 100 && (f=fopen(path,FOPRB)) != NULL ; i++) {
        fclose(f);
        if ((dot=strchr(name,'.')) == NULL) {
            dot="";
        }
        dbsputf(path,"%.100s\\%.4s%04X%s",dir,name,(USHORT)dbsSerial(),dot);
    }
    return(rename(temp,path) == 0);
}

static INT
fupupl(INT code)                        /* the server's upload handler     */
{
    struct session *s=sess[usrnum];
    CHAR dir[DBS_QPATH], path[DBS_QPATH];

    if (s == NULL) {
        return(code == FUPBEG ? 0 : 1);
    }
    s->progress=lngtck;
    sprintf(dir,"%.100s%s",inbound,s->secure ? "" : "\\UNSECURE");
    switch (code) {
    case FUPBEG:
        dbsRxName(ftfscb->fname,s->rxname);
        sprintf(s->rxtemp,"%s\\RX%04X.TMP",dir,usrnum);
        unlink(s->rxtemp);
        DBSCOPY(ftfbuf,s->rxtemp);
        dbsTrace(0,0x0100,"Receive start",s->rxname);
        return(1);
    case FUPEND:                        /* give it its name, now complete  */
        if (dbsRxSave(dir,s->rxtemp,s->rxname,path)) {
            DBSCOPY(ftfbuf,path);
            s->nrecv++;
            received(path);
            askedfor(s,path);
        }
        else {
            ftfbuf[0]='\0';
            writetolog("Could not save",path);
        }
        s->rxtemp[0]='\0';
        return(1);
    case FUPSKP:
        dbsTrace(0,0x0200,"Skipped",s->rxname);
        if (s->rxtemp[0] != '\0') {
            unlink(s->rxtemp);
        }
        return(1);
    case FUPFIN:
        takeline();
        if (s->calling) {               /* both ways are done              */
            s->good=1;
            hangup(s);
            return(1);
        }
        s->stage=SEND;
        s->last=lngtck;
        return(1);
    case FUPHUP:
        endsession();
        return(1);
    }
    return(0);                          /* FUPPTH: nothing to resume       */
}

static INT
tshdnl(INT code)                        /* the server's download handler   */
{
    struct session *s=sess[usrnum];
    INT i;

    if (s == NULL) {
        if (code == TSHDSC) {
            strcpy(tshmsg,"mail");
        }
        return(code == TSHFIN || code == TSHHUP);
    }
    s->progress=lngtck;
    switch (code) {
    case TSHDSC:
        strcpy(tshmsg,"mail");
        return(1);
    case TSHVIS:
        return(1);
    case TSHSCN:
    case TSHNXT:
        s->cur=code == TSHSCN ? 0 : s->cur+1;
        if (s->cur >= s->nq) {
            return(0);
        }
        sprintf(tshmsg,"%d",s->cur);
        return(1);
    case TSHBEG:
        i=atoi(ftgptr->tagspc);
        if (i < 0 || i >= s->nq) {
            return(0);
        }
        strcpy(tshmsg,s->q[i].path);
        strcpy(ftfscb->fname,s->q[i].name);
        dbsTrace(0,0x0200,"Sending",s->q[i].name);
        return(1);
    case TSHEND:
        i=atoi(ftgptr->tagspc);
        if (i >= 0 && i < s->nq) {
            s->q[i].sent=1;
            s->nsent++;
            dbsTrace(0,0x0100,"Sent",s->q[i].name);
        }
        return(1);
    case TSHFIN:
        takeline();
        sentall(s);
        return(1);
    case TSHHUP:
        endsession();
        return(1);
    }
    return(1);
}

static VOID
sendline(const CHAR *out)
{
    if (out[0] != '\0') {
        btuxct(usrnum,strlen(out),out);
    }
}

/*--- YooHoo and FTS-0001 -------------------------------------------------*/

static VOID
sendn(const UCHAR *out, INT n)
{
    if (n > 0) {
        btuxct(usrnum,n,(CHAR *)out);
    }
}

static VOID
whois(struct session *s,  /* the session */
      UINT zone,          /* zone (0: our first zone) */
      UINT net,           /* net */
      UINT node,          /* node */
      UINT point,         /* point */
      const CHAR *pw)     /* password they gave */
{
    if (zone == 0 && nouradr > 0) {
        zone=ouradr[0].zone;
    }
    sprintf(s->e.them.addresses,"%u:%u/%u",zone,net,node);
    if (point != 0) {
        dbsputf(s->e.them.addresses+strlen(s->e.them.addresses),".%u",point);
    }
    stzcpy(s->e.them.password,pw,sizeof(s->e.them.password));
}

static VOID
yoopoll(struct session *s)
{
    UCHAR out[OLD_OUT];
    CHAR buf[INPSIZ], pw[11];
    struct dbsnode node;
    INT n;

    while (s->y.state == OLD_RUNNING
       && (n=btuica(usrnum,buf,sizeof(buf))) > 0) {
        n=dbsYooInput(&s->y,(UCHAR *)buf,n,out);
        if (s->yus.password[0] == '\0' && s->y.them.net != 0) {
            whois(s,s->y.them.zone,s->y.them.net,s->y.them.node,
                 s->y.them.point,"");
            if (nodeaddress(s->e.them.addresses,&node)) {
                dbsLinkPassword(&node,pw); /* they check ours     */
                stzcpy(s->yus.password,pw,sizeof(s->yus.password));
            }
        }
        sendn(out,n);
    }
    if (lngtck != s->last) {
        n=(INT)(lngtck-s->last);
        s->last=lngtck;
        sendn(out,dbsYooTick(&s->y,n,out));
    }
    if (s->y.state == OLD_FAILED) {
        writetolog("Mail call","YooHoo handshake failed");
        hangup(s);
    }
    else if (s->y.state == OLD_DONE) {
        whois(s,s->y.them.zone,s->y.them.net,s->y.them.node,
             s->y.them.point,s->y.them.password);
        identify(s);
    }
}

static VOID
ftsdir(struct session *s,  /* the session */
       CHAR *dir)          /* inbound folder out */
{
    dbsputf(dir,"%.100s%s",inbound,s->secure ? "" : "\\UNSECURE");
}

static INT
xbegin(VOID *v,           /* the session */
       const CHAR *name,  /* file name sent */
       LONG size)         /* its size */
{
    struct session *s=(struct session *)v;
    CHAR dir[DBS_QPATH];

    (VOID)size;
    if (name[0] == '\0' || s->pktname[0] == '\0') {
        sprintf(s->rxname,"%08lX.PKT",dbsSerial());
    }
    else {
        dbsRxName(name,s->rxname);
    }
    ftsdir(s,dir);
    sprintf(s->rxtemp,"%s\\RX%04X.TMP",dir,usrnum);
    unlink(s->rxtemp);
    s->rxfp=fopen(s->rxtemp,FOPWB);
    return(s->rxfp != NULL);
}

static INT
xwrite(VOID *v,         /* the session */
       const UCHAR *p,  /* received data */
       INT n)           /* its length */
{
    struct session *s=(struct session *)v;

    return((INT)fwrite(p,1,n,s->rxfp) == n);
}

static UINT
le(const UCHAR *p)
{
    return(p[0]|(p[1]<<8));
}

/*
 * ftswho - who sent this first packet?
 */
static GBOOL
ftswho(struct session *s,  /* the session */
       const CHAR *path)   /* first packet received */
{
    UCHAR h[58];
    CHAR pw[9];
    FILE *f;
    UINT zone, point=0;

    if ((f=fopen(path,FOPRB)) == NULL) {
        return(FALSE);
    }
    if (fread(h,1,sizeof(h),f) != sizeof(h) || le(h+18) != 2) {
        fclose(f);
        return(FALSE);
    }
    fclose(f);
    movmem(h+26,pw,8);
    pw[8]='\0';
    zone=le(h+34);
    if (le(h+44)&1) {                   /* type 2+ capability word         */
        if (le(h+46) != 0) {
            zone=le(h+46);
        }
        point=le(h+50);
    }
    whois(s,zone,le(h+20),le(h),point,pw);
    return(TRUE);
}

static INT
xend(VOID *v,    /* the session */
     INT whole)  /* TRUE if the file came whole */
{
    struct session *s=(struct session *)v;
    CHAR dir[DBS_QPATH], path[DBS_QPATH];
    GBOOL first=s->pktname[0] == '\0';

    if (s->rxfp == NULL || fclose(s->rxfp) != 0) {
        whole=0;
    }
    s->rxfp=NULL;
    if (!whole) {
        unlink(s->rxtemp);
        return(0);
    }
    if (first) {                        /* the packet says who is calling  */
        stzcpy(s->pktname,s->rxname,sizeof(s->pktname));
        if (ftswho(s,s->rxtemp)) {
            identify(s);
        }
        if (s->stage != RECEIVE) {      /* refused or unreadable           */
            ftsdir(s,dir);
            dbsRxSave(dir,s->rxtemp,s->rxname,path);
            return(0);
        }
        s->stage=FTSRX;
    }
    ftsdir(s,dir);
    if (!dbsRxSave(dir,s->rxtemp,s->rxname,path)) {
        return(0);
    }
    s->nrecv++;
    received(path);
    askedfor(s,path);
    return(1);
}

static INT
xfile(VOID *v,     /* the session */
      INT i,       /* file number */
      CHAR *name,  /* its name out */
      LONG *size)  /* its size out */
{
    struct session *s=(struct session *)v;
    FILE *f;

    if (i >= s->nq || (f=fopen(s->q[i].path,FOPRB)) == NULL) {
        return(0);
    }
    *size=filelength(fileno(f));
    fclose(f);
    DBSCOPY(name,s->q[i].name);
    return(1);
}

static INT
xread(VOID *v,   /* the session */
      INT i,     /* file number */
      LONG at,   /* offset */
      UCHAR *p,  /* where the data goes */
      INT n)     /* bytes wanted */
{
    struct session *s=(struct session *)v;
    FILE *f;

    if ((f=fopen(s->q[i].path,FOPRB)) == NULL) {
        return(0);
    }
    fseek(f,at,SEEK_SET);
    n=(INT)fread(p,1,n,f);
    fclose(f);
    return(n);
}

static VOID
xsent(VOID *v,  /* the session */
      INT i)    /* file number */
{
    struct session *s=(struct session *)v;

    s->q[i].sent=1;
    s->nsent++;
    dbsTrace(0,0x0100,"Sent",s->q[i].name);
}

static struct xmio xio={xbegin,xwrite,xend,xfile,xread,xsent};

static VOID
packetfirst(struct session *s)          /* FTS-0001 sends a packet first   */
{
    static UCHAR h[60];
    struct dbsqfile t;
    struct dbsnode node;
    CHAR pw[11];
    FILE *f;
    INT i, n;

    for (i=0 ; i < s->nq ; i++) {
        n=strlen(s->q[i].name);
        if (n > 4 && sameas(s->q[i].name+n-4,".PKT")) {
            movmem(&s->q[i],&t,sizeof(t));
            movmem(&s->q[0],&s->q[i],sizeof(t));
            movmem(&t,&s->q[0],sizeof(t));
            return;
        }
    }
    if ((s->nq == 0 && !s->calling) || s->nq == DBS_QMAX
     || !nodeaddress(s->e.them.addresses,&node)) {
        return;
    }
    setmem(&t,sizeof(t),0);             /* only files: an empty packet     */
    sprintf(t.name,"%08lX.PKT",dbsSerial());
    sprintf(t.path,"%.100s\\STAGE\\%s",outpkts,t.name);
    t.del=1;
    setmem(h,sizeof(h),0);
    dbsLinkPassword(&node,pw);
    h[0]=(UCHAR)ouradr[0].node;
    h[1]=(UCHAR)(ouradr[0].node>>8);
    h[2]=(UCHAR)node.node;
    h[3]=(UCHAR)(node.node>>8);
    h[18]=2;
    h[20]=(UCHAR)ouradr[0].net;
    h[21]=(UCHAR)(ouradr[0].net>>8);
    h[22]=(UCHAR)node.net;
    h[23]=(UCHAR)(node.net>>8);
    dbsncpy((CHAR *)h+26,pw,8);
    h[34]=(UCHAR)ouradr[0].zone;
    h[36]=(UCHAR)node.zone;
    if ((f=fopen(t.path,FOPWB)) == NULL) {
        return;
    }
    fwrite(h,1,sizeof(h),f);
    fclose(f);
    movmem(&s->q[0],&s->q[1],s->nq*sizeof(t));
    movmem(&t,&s->q[0],sizeof(t));
    s->nq++;
}

static VOID
ftspoll(struct session *s)
{
    UCHAR out[OLD_OUT];
    CHAR buf[256];
    INT n, i, m, k;

    for (k=0 ; k < 8 && s->x.state == OLD_RUNNING ; k++) {
        if ((n=btuica(usrnum,buf,sizeof(buf))) <= 0) {
            break;
        }
        s->progress=lngtck;
        for (i=0 ; i < n && s->x.state == OLD_RUNNING ; i++) {
            m=dbsXmByte(&s->x,(UCHAR)buf[i],out);
            sendn(out,m);
        }
    }
    if (lngtck != s->last && s->x.state == OLD_RUNNING) {
        n=(INT)(lngtck-s->last);
        s->last=lngtck;
        sendn(out,dbsXmTick(&s->x,n,out));
    }
    if (s->stage == HANGUP) {           /* refused part way                */
        sendn((const UCHAR *)"\030\030\030",3);
    }
    else if (s->x.state == OLD_FAILED) {
        writetolog(s->who,"FTS-0001 transfer failed");
        hangup(s);
    }
    else if (s->x.state == OLD_DONE && !s->x.sending) {
        if (s->calling) {
            s->good=1;
            hangup(s);
            return;
        }
        if (s->pktname[0] == '\0') {
            writetolog("Mail call","No packet received");
            hangup(s);
            return;
        }
        btubsz(usrnum,INPSIZ,OUTSIZ);
        queueup(s);
        packetfirst(s);
        s->stage=FTSTX;
        sendn(out,dbsXsStart(&s->x,&xio,s,out));
    }
    else if (s->x.state == OLD_DONE && s->calling) {
        strcpy(s->pktname,"-");         /* we already know who they are    */
                                 /* (resizing would drop the EOT)   */
        s->stage=FTSRX;
        sendn(out,dbsXrStart(&s->x,&xio,s,out));
    }
    else if (s->x.state == OLD_DONE) {
        sendn((const UCHAR *)"\030",1); /* no file requests here */
        hangup(s);
    }
}

/*--- calls we place ------------------------------------------------------*/

#define DIALWAIT    90                  /* seconds for CONNECT             */
#define SENSETRIES  20
#define NBACK       24

static struct {                         /* systems not to dial for a while */
    struct dbsnode node;
    ULONG until;
    INT fails;
} back[NBACK];

static INT
backoff(const struct dbsnode *node,  /* the system */
        GBOOL add)                   /* TRUE to add it if it is missing */
{
    INT i, old=0;

    for (i=0 ; i < NBACK ; i++) {
        if (back[i].until != 0
         && memcmp(&back[i].node,node,sizeof(*node)) == 0) {
            return(i);
        }
        if (back[i].until < back[old].until) {
            old=i;
        }
    }
    if (!add) {
        return(-1);
    }
    back[old].node=*node;
    back[old].fails=0;
    back[old].until=1;
    return(old);
}

static VOID
dialdone(const struct session *s)
{
    INT i=backoff(&s->dialed,TRUE);

    dbsCallResult(&s->dialed,s->good);
    if (s->good) {
        back[i].until=lngtck+30;
        back[i].fails=0;
        dbsCrashWaiting(&s->dialed,TRUE);
    }
    else {
        back[i].until=lngtck+300;
        back[i].fails++;
    }
}

static VOID
dialfail(struct session *s,  /* the session */
         const CHAR *why)    /* why, for the log */
{
    writetolog(s->who,why);
    hangup(s);
}

static VOID
dialpoll(struct session *s)             /* waiting for the modem           */
{
    static const CHAR *bad[]={"NO CARRIER","NO DIAL","BUSY","NO ANSWER",
                         "ERROR","RINGING"};
    static const CHAR *why[]={"Cancel (NO CARRIER)","Cancel (NO DIALTONE)",
                         "Cancel (BUSY)","Cancel (NO ANSWER)",
                         "Cancel (ERROR)","Cancel (RING)"};
    CHAR ch;
    INT i, n;

    while (btuica(usrnum,&ch,1) == 1) {
        if ((n=strlen(s->text)) == sizeof(s->text)-1) {
            movmem(s->text+1,s->text,n--);
        }
        if (ch != '\0') {
            s->text[n++]=ch;
            s->text[n]='\0';
        }
        if (strstr(s->text,"CONNECT") != NULL && ch == '\r') {
            dbsTrace(0,0x0001,s->who,"Connected");
            s->text[0]='\0';
            s->stage=SENSE;
            s->last=lngtck+1;           /* let the line settle             */
            return;
        }
        if (ch == '\r') {                /* the line the modem just ended   */
            CHAR *e=s->text+strlen(s->text)-1, *p=e;

            while (p > s->text && p[-1] != '\r' && p[-1] != '\n') {
                p--;
            }
            if (p < e) {
                *e='\0';
                dbsTrace(0,0x0020,"Modem says",p);
                *e='\r';
            }
        }
        for (i=0 ; i < 6 ; i++) {
            if (strstr(s->text,bad[i]) != NULL) {
                dialfail(s,why[i]);
                return;
            }
        }
    }
    if (lngtck-s->started > DIALWAIT) {
        sendn((const UCHAR *)"\r",1);
        dialfail(s,"Cancel (no connection)");
    }
}

static VOID
ftscall(struct session *s, CHAR first)  /* they want FTS-0001              */
{
    UCHAR out[OLD_OUT];
    CHAR pw[11];

    s->kind=K_FTS;
    whois(s,s->dialed.zone,s->dialed.net,s->dialed.node,s->dialed.point,"");
    linkpw(s,&s->dialed,pw);
    stzcpy(s->e.them.password,pw,sizeof(s->e.them.password));
    s->secure=pw[0] != '\0' || dbsInsecureOk(&s->dialed);
    writetolog(s->who,"Connect (DIAL-OUT) (FTS-0001)");
    btubsz(usrnum,INPSIZ,OUTSIZ);
    queueup(s);
    packetfirst(s);
    s->stage=FTSTX;
    sendn(out,dbsXsStart(&s->x,&xio,s,out));
    sendn(out,dbsXmByte(&s->x,(UCHAR)first,out));
}

static VOID
sensepoll(struct session *s)            /* which handshake do they speak?  */
{
    static const UCHAR old[]={YOOHOO,YOOHOO,TSYNCH,TSYNCH};
    UCHAR out[OLD_OUT];
    CHAR buf[256];
    INT n, i, m, every;

    while ((n=btuica(usrnum,buf,sizeof(buf))) > 0) {
        if (n == 1 && (buf[0] == 'C' || buf[0] == 0x15) && s->sensed >= 2) {
            ftscall(s,buf[0]);
            return;
        }
        for (i=0 ; i < n ; i++) {
            if (buf[i] == 0x05 && s->sensed >= 2) { /* ENQ: YooHoo  */
                s->kind=K_YOOHOO;
                s->stage=SHAKE;
                s->last=lngtck;
                dbsYooCall(&s->y,&s->yus,out);
                sendn(out,dbsYooInput(&s->y,(UCHAR *)buf+i,1,out));
                return;
            }
            if ((m=strlen(s->text)) == sizeof(s->text)-1) {
                movmem(s->text+1,s->text,m--);
            }
            if (buf[i] != '\0') {
                s->text[m++]=buf[i];
                s->text[m]='\0';
            }
            if (strstr(s->text,"EMSI_REQ") != NULL) {
                s->kind=K_EMSI;
                s->stage=SHAKE;
                s->last=lngtck;
                dbsEmsiStart(&s->e,1,&s->us,emsiout);
                dbsEmsiInput(&s->e,"**EMSI_REQA77E\r",15,emsiout);
                sendline(emsiout);      /* the request we just saw         */
                return;
            }
        }
    }
    every=atoi(dbsOpt(29));             /* AUTOCR                          */
    if (lngtck >= s->last) {
        s->last=lngtck+(every > 0 && every < 30 ? every : 3);
        if (++s->sensed > SENSETRIES) {
            dialfail(s,"No mailer answered");
            return;
        }
        sendn((const UCHAR *)"\r",1);
        if (s->sensed&1) {
            sendline("**EMSI_INQC816\r**EMSI_INQC816\r");
        }
        else {
            sendn(old,sizeof(old));
        }
    }
}

/*--- nothing to send: the caller still expects a Zmodem batch ------------*/

#define ZRQINIT "rz\r**\030B00000000000000\r\212\021"
#define ZFIN    "**\030B0800000000022d\r\212"

static VOID
emptybatch(struct session *s)
{
    CHAR buf[256];
    INT n, i;

    while ((n=btuica(usrnum,buf,sizeof(buf))) > 0) {
        for (i=0 ; i < n ; i++) {       /* look for a hex header's start   */
            movmem(s->tail+1,s->tail,3);
            s->tail[3]=buf[i];
            if (memcmp(s->tail,"\030B01",4) == 0) { /* ZRINIT      */
                sendn((const UCHAR *)ZFIN,sizeof(ZFIN)-1);
            }
            else if (memcmp(s->tail,"\030B08",4) == 0) { /* ZFIN        */
                sendn((const UCHAR *)"OO",2);
                sentall(s);
                return;
            }
        }
    }
    if (lngtck != s->last) {
        s->last=lngtck;
        if (++s->empty > 30) {
            hangup(s);
        }
        else if (s->empty%5 == 1) {
            sendn((const UCHAR *)ZRQINIT,sizeof(ZRQINIT)-1);
        }
    }
}

static VOID
linepoll(VOID)                          /* the session between transfers   */
{
    struct session *s=sess[usrnum];
    CHAR buf[INPSIZ];
    INT n, i;

    if (s == NULL) {
        stop_polling(usrnum);
        return;
    }
    if (s->traced != s->stage+1 && dbsTracing(1,0x0008)) {
        s->traced=s->stage+1;
        sprintf(buf,"channel %02x %s",channel[usrnum],
              s->stage < 10 ? stages[s->stage] : "");
        writetolog("STATUS",buf);
    }
    switch (s->stage) {
    case FTSRX:
    case FTSTX:
        ftspoll(s);
        return;
    case EMPTY:
        s->progress=lngtck;
        emptybatch(s);
        return;
    case DIALING:
        dialpoll(s);
        return;
    case SENSE:
        sensepoll(s);
        return;
    case SHAKE:
        if (!s->begun) {
            if (lngtck == s->started) {
                return;
            }
            s->begun=1;
            s->last=lngtck;
            btucli(usrnum);
            clmline();                  /* the login has taken it back     */
            if (s->kind == K_YOOHOO) {
                UCHAR out[OLD_OUT];

                sendn(out,dbsYooStart(&s->y,&s->yus,out));
            }
            else if (s->kind == K_FTS) {
                UCHAR out[OLD_OUT];

                btubsz(usrnum,OUTSIZ,INPSIZ); /* big input buffer      */
                s->stage=FTSRX;
                sendn(out,dbsXrStart(&s->x,&xio,s,out));
            }
            else {
                dbsEmsiStart(&s->e,0,&s->us,emsiout);
                sendline(emsiout);
            }
            return;
        }
        if (s->kind == K_YOOHOO) {
            yoopoll(s);
            return;
        }
        while (s->e.state == EMSI_RUNNING
           && (n=btuica(usrnum,buf,sizeof(buf))) > 0) {
            dbsEmsiInput(&s->e,buf,n,emsiout);
            sendline(emsiout);
        }
        if (lngtck != s->last && s->e.state == EMSI_RUNNING) {
            i=(INT)(lngtck-s->last);
            s->last=lngtck;
            dbsEmsiTick(&s->e,i,emsiout);
            sendline(emsiout);
        }
        if (s->e.state == EMSI_FAILED) {
            writetolog("Mail call","Handshake failed");
            hangup(s);
        }
        else if (s->e.state == EMSI_DONE) {
            identify(s);
        }
        return;
    case RECEIVE:
        s->progress=lngtck;
        stop_polling(usrnum);
        btutrg(usrnum,0);
        fileup("","Z",fupupl);
        clrprf();
        return;
    case SEND:
        s->progress=lngtck;
        queueup(s);
        if (s->nq == 0) {
            s->stage=EMPTY;
            s->last=lngtck;
            return;
        }
        if (!ftgnew()) {
            writetolog(s->who,"Out of file tags");
            hangup(s);
            return;
        }
        s->stage=SENDING;
        stzcpy(ftgptr->tagspc,"DBSMAIL",TSLENG);
        ftgptr->flags=FTGWLD;
        ftgptr->tshndl=tshdnl;
        stop_polling(usrnum);
        btutrg(usrnum,0);
        ftgsbm("Z");
        clrprf();
        return;
    case HANGUP:                        /* the timer finishes it           */
        stop_polling(usrnum);
        return;
    }
}

static GBOOL
dbsinp(VOID)
{
    return(TRUE);
}

/* A caller with no User-ID who drops is passed only to this routine, so a
   lost carrier ends the session here (dfsthn() would do nothing). */

static VOID
dbsstat(VOID)
{
    if ((status == RING || status == LOST2C) && sess[usrnum] != NULL) {
        stop_polling(usrnum);           /* the line has dropped            */
        endsession();
        rstchn();
        return;
    }
    dfsthn();
}

static VOID
dbshup(VOID)
{
    endsession();
}

static VOID
watchdog(VOID)                          /* hang up; nothing waits for ever */
{
    struct session *x;
    INT i;

    for (i=0 ; i < nterms ; i++) {
        if ((x=sess[i]) == NULL) {
            continue;
        }
        if (x->stage == HANGUP ? lngtck > x->last+3
                          : lngtck-x->progress > IDLEMAX) {
            curusr(i);
            if (x->stage != HANGUP) {
                writetolog(x->who,"No progress, hanging up");
            }
            stop_polling(usrnum);
            endsession();
            rstchn();
        }
    }
    rtkick(1,watchdog);
}

static GBOOL
sensing(VOID)                           /* is this channel in a group?     */
{
    INT i, chn=channel[usrnum];

    for (i=0 ; i < NGROUPS ; i++) {
        if (chn >= grpfirst[i] && chn < grpfirst[i]+grpcount[i]) {
            return(TRUE);
        }
    }
    return(FALSE);
}

static struct session *
newsession(INT kind)                    /* a clean one for this channel    */
{
    struct session *s;
    INT i, n;

    if (pool[usrnum] == NULL) {
        pool[usrnum]=(struct session *)alczer(sizeof(struct session));
    }
    s=pool[usrnum];
    setmem(s,sizeof(struct session),0);
    for (i=0,n=0 ; i < nouradr && n < sizeof(s->us.addresses)-30 ; i++) {
        n+=dbsputf(s->us.addresses+n,"%s%u:%u/%u",n ? " " : "",
                 ouradr[i].zone,ouradr[i].net,ouradr[i].node);
    }
    strcpy(s->us.link,"8N1");
    strcpy(s->us.compat,"ZMO");
    stzcpy(s->us.system,bbsttl,sizeof(s->us.system));
    strcpy(s->us.sysop,"Sysop");
    strcpy(s->us.mailer,"DBSMail");
    strcpy(s->us.version,VERSION);
    stzcpy(s->us.baud,dbsOpt(47),sizeof(s->us.baud)); /* HIBAUD    */
    stzcpy(s->us.flags,dbsOpt(46),sizeof(s->us.flags)); /* FLAGS     */
    s->e.us=&s->us;
    s->stage=SHAKE;
    s->kind=(SHORT)kind;
    stzcpy(s->yus.name,bbsttl,sizeof(s->yus.name));
    strcpy(s->yus.sysop,"Sysop");
    if (nouradr > 0) {
        s->yus.zone=ouradr[0].zone;
        s->yus.net=ouradr[0].net;
        s->yus.node=ouradr[0].node;
    }
    s->yus.caps=0x0004;                 /* Zmodem                          */
    s->started=s->progress=lngtck;
    stzcpy(s->who,"Mail call",sizeof(s->who));
    return(s);
}

static VOID
ansline(INT kind)                       /* a mailer is calling             */
{
    sess[usrnum]=newsession(kind);
    takeline();
    shocst("DBSMail mail call","Channel %02x, %lu baud",channel[usrnum],
          (ULONG)usrptr->baud);
}


/*
 * dbsDialOn - call a system on this channel
 */
VOID EXPORT
dbsDialOn(INT unum,                    /* channel to dial on */
          const struct dbsnode *node,  /* system to call */
          const CHAR *number)          /* number to dial */
{
    struct session *s;
    CHAR pw[11], line[90];
    INT was=usrnum;

    curusr(unum);
    s=newsession(K_EMSI);
    s->calling=1;
    strcpy(s->us.link,"8N1,PUA");       /* send everything you hold        */
    s->begun=1;                         /* nothing to answer first         */
    s->dialed=*node;
    s->stage=DIALING;
    sprintf(s->who,"%u:%u/%u",node->zone,node->net,node->node);
    dbsLinkPassword(node,pw);
    stzcpy(s->us.password,pw,sizeof(s->us.password));
    stzcpy(s->yus.password,pw,sizeof(s->yus.password));
    sess[usrnum]=s;
    takeline();
    btucli(usrnum);
    sprintf(line,"%.19s%.40s",dbsOpt(27),number);
    dbsputf(line+strlen(line),"%.19s\r",dbsOpt(28));
    dbsTrace(0,0x0020,"Dial string",line);
    sendn((const UCHAR *)line,strlen(line));
    sprintf(line,"Dialing %.40s, channel %02x",number,channel[usrnum]);
    writetolog(s->who,line);
    curusr(was);
}

static INT
freeline(VOID)                          /* an idle modem or serial channel */
{
    UINT first=0, last=0;
    INT i, t;

    sscanf(dbsOpt(40),"%x",&first);     /* STRTCHN                         */
    sscanf(dbsOpt(41),"%x",&last);      /* ENDCHN                          */
    for (i=nterms-1 ; i >= 0 ; i--) {
        if (sess[i] != NULL || (UINT)channel[i] < first
         || (UINT)channel[i] > last) {
            continue;
        }
        t=grtype[grpnum[i]];
        if ((t == GTMODEM || t == GTMLOCK || t == GTSERIAL)
         && usroff(i)->usrcls == VACANT && usroff(i)->state == AWAITC) {
            return(i);
        }
    }
    return(-1);
}

/*
 * trydial - TRUE once a call was started
 */
static GBOOL
trydial(const struct dbsnode *node,  /* system to call */
        INT chan)                    /* channel to try */
{
    CHAR raw[48], number[64], who[40];
    INT i, limit=0;

    if (dbsCanCall(node) || isonline(node)) {
        return(FALSE);                  /* by TCP/IP, or in session        */
    }
    for (i=0 ; i < nterms ; i++) {
        if (sess[i] != NULL && sess[i]->calling
         && memcmp(&sess[i]->dialed,node,sizeof(*node)) == 0) {
            return(FALSE);
        }
    }
    if ((i=backoff(node,FALSE)) >= 0 && lngtck < back[i].until) {
        return(FALSE);
    }
    if (!dbsCrashWaiting(node,FALSE)) {
        if (!dbsCallReason(node,&limit)
         || (limit != 0 && i >= 0 && back[i].fails >= limit)) {
            return(FALSE);
        }
    }
    number[0]='\0';
    if (dbsNodePhone(node,raw,sizeof(raw))) {
        dbsPhoneEdit(raw,number,sizeof(number));
    }
    if (number[0] == '\0' || number[0] == '-'
     || strncmp(number,"000-",4) == 0) {
        sprintf(who,"%u:%u/%u",node->zone,node->net,node->node);
        writetolog(who,"No phone number in nodelist (NO DIAL)");
        i=backoff(node,TRUE);
        back[i].until=lngtck+3600;
        return(FALSE);
    }
    dbsDialOn(chan,node,number);
    return(TRUE);
}

static VOID
dialtimer(VOID)                         /* anyone to ring?                 */
{
    static struct dbsfind q;
    struct dbsnode node;
    CHAR on[SETVSZ];
    INT found;
    INT i, chan;

    if (!dbsSetGet("DIAL",on) || !sameas(on,"ON")) {
        rtkick(10,dialtimer);
        return;
    }
    if ((chan=freeline()) < 0) {        /* all busy: KICKOFF seconds       */
        rtkick(atoi(dbsOpt(37)),dialtimer);
        return;
    }
    rtkick(10,dialtimer);
    for (i=0 ; dbsPollAt(i,&node) ; i++) {
        if (trydial(&node,chan)) {
            return;
        }
    }
    for (found=dbsFirstQueued(&q,passdir) ; found ; found=dbsNextQueued(&q)) {
        if (filetoaddress(q.name,&node) && trydial(&node,chan)) {
            dbsEndQueued(&q);
            return;
        }
    }
}

static GBOOL
twice(const CHAR *b,  /* text */
      INT want)          /* character to count */
{
    INT n=0;

    for ( ; *b != '\0' ; b++) {
        n+=(UCHAR)*b == want;
    }
    return(n > 1);
}


/*
 * dbsstatusprint - calls on BBS channels
 */
VOID
dbsstatusprint(FILE *f,
               const CHAR *detail,      /* ONLINED: channel, stage, who, */
               const CHAR *total)       /* time left.  ONLINET: count */
{
    CHAR counts[48];
    INT i, users=0;
    LONG left;

    for (i=0 ; i < nterms ; i++) {
        if (sess[i] != NULL) {
            left=IDLEMAX-(lngtck-sess[i]->progress);
            sprintf(counts,"%s",
                  sess[i]->stage < 10 ? stages[sess[i]->stage] : "");
            fprintf(f,detail,channel[i],counts,sess[i]->who,
                  (INT)(left > 0 ? left : 0L));
            fprintf(f,"     %d received, %d sent\r",sess[i]->nrecv,
                  sess[i]->nsent);
            users++;
        }
    }
    fprintf(f,total,users);
    fprintf(f,"\r");
}

/*
 * sensetrace - DBSMAIL.LO7, as before
 */
static VOID
sensetrace(const CHAR *got,     /* what just came in */
           INT len,             /* its length; nothing new: no trace */
           const CHAR *b)       /* everything sensed so far */
{
    FILE *f;

    if (len > 0 && dbsTracing(1,0x0004)
     && (f=fopen("DBSMAIL.LO7",FOPAA)) != NULL) {
        fprintf(f,"*GOT %02X *%.*s\n",usrnum,len,got);
        fprintf(f,"*SEE %02X *%s\n",usrnum,b);
        fclose(f);
    }
}


/*
 * emsisence - autosense handler
 */
static GBOOL
emsisence(UINT snccon,   /* 0 when sensing starts */
          CHAR *incbuf,  /* input so far */
          INT nbytes)    /* its length */
{
    CHAR *b=sniff+usrnum*SNIFSIZ;
    static CHAR line[SETVSZ];
    INT n, i, cancel=atoi(dbsOpt(141)); /* CHAR4SNC                       */
    CHAR *got=incbuf;
    INT len=nbytes;

    if (usrptr->usrcls > ONLINE) {      /* a module's own channel (a       */
        return(TRUE);                   /* dial-out, say); not a caller    */
    }
    if (snccon == 0) {
        b[0]='\0';
        if (!sensing()) {
            return(TRUE);
        }
        stzcpy(line,dbsOpt(144),sizeof(line)-2); /* SENCING          */
        if (line[0] != '\0') {
            strcat(line,"\r\n");
            btuxct(usrnum,strlen(line),line);
        }
        return(FALSE);
    }
    if (!sensing() || sess[usrnum] != NULL) {
        return(TRUE);
    }
    for (n=strlen(b) ; nbytes > 0 ; nbytes--, incbuf++) {
        if (n == SNIFSIZ-1) {
            movmem(b+1,b,--n);
        }
        if (*incbuf != '\0') {
            if (cancel != 0             /* a person, in a hurry          */
             && toupper(*incbuf&0xFF) == toupper(cancel)) {
#ifdef __MSDOS__
                austim[usrnum]-=auswait; /* end all sensing     */
#endif                                  /* WG 3.x keeps that timer to itself*/
                return(TRUE);
            }
            b[n++]=*incbuf;
        }
        b[n]='\0';
        i=-1;                           /* which handshake, if any         */
        if (strstr(b,"EMSI_INQ") != NULL) {
            i=K_EMSI;
        }
        else if (twice(b,YOOHOO)) {
            i=K_YOOHOO;
        }
        else if (twice(b,TSYNCH)) {
            i=K_FTS;
        }
        if (i >= 0) {
            sensetrace(got,len,b);
            b[0]='\0';
            ansline(i);
            return(TRUE);
        }
    }
    sensetrace(got,len,b);              /* not recognised (yet)            */
    return(FALSE);
}

VOID
dbsLineInit(VOID)
{
    CHAR dir[DBS_QPATH];
    INT i;

    for (i=0 ; i < NGROUPS ; i++) {
        UINT first=0;

        sscanf(dbsOpt(MAILSG01+i*2),"%x",&first);
        grpfirst[i]=first;
        grpcount[i]=atoi(dbsOpt(MAILSG01+i*2+1));
    }
    sess=(struct session **)alczer(nterms*sizeof(struct session *));
    pool=(struct session **)alczer(nterms*sizeof(struct session *));
    sniff=(CHAR *)alczer(nterms*SNIFSIZ);
    emsiout=(CHAR *)alczer(EMSI_OUT);
    sprintf(dir,"%.100s\\UNSECURE",inbound);
    mkdir(inbound);
    mkdir(dir);
    stzcpy(dbsmodule.descrp,gmdnam("DBSMAIL.MDF"),MNMSIZ);
    mailstt=register_module(&dbsmodule);
    regautsns(emsisence);
    if (auswait < 20*16) {
        auswait=20*16;
    }
    rtkick(1,watchdog);
    rtkick(15,dialtimer);
}
