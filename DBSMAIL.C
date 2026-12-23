/****************************************************************************
 *                                                                          *
 *   DBSMail - FidoNet mailer / tosser for Worldgroup               v2.10e  *
 *                                                                          *
 *   DBSMAIL.C - module start-up and the inbound toss task                  *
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
   2.10e: the allow list build gives back its database block when a list
   cannot be opened.
   2.10d: a packet is removed only when every message in it has been
   imported, was already here, or has been saved for later; a message is
   remembered as seen only once it has been imported.
*/

#include "gcomm.h"
#include "majorbbs.h"
#include "gme.h"
#include "dfaapi.h"
#include "dbstoss.h"
#include "dbsrout.h"
#include "dbszip.h"
#include "dbsmod.h"
#include "DBSCRT.H"


/* option numbers in DBSMAIL.MSG */
#define DBSPFX     11
#define LOGLVL     20
#define LOGLVL2    21
#define LOGFILE    22
#define MAXMCOLS   23
#define DUPENUMB   26
#define OUTPKTS    30
#define INBND      32
#define ZONEN01    58
#define ALLOW01    48
#define HIDEAKA1   68
#define DBSEML    161
#define DBSFRM    162
#define DFHEADER  163
#define DFDETAIA  164
#define DFDETAIC  165
#define DFDETAIR  166
#define DFDETAIO  167
#define DFDETAIN  168
#define DFDETAIF  169
#define DFTAILER  170
#define DFBADPSS  171
#define HELPAFIX  172
#define TEARLINE  263

#define DBSKEY      2
#define DBSCHG      3
#define DBSATKY     4
#define DBSATCH     5
#define DBSPKCH     6
#define DBSRRKY     7
#define DBSRRCH     8
#define DBSNAM     12
#define DBSDSC     13
#define DBSXMP     14
#define DBSHLP     15
#define OUTBND     31
#define MHSOUT     34
#define TSHCAN     35
#define ORIGIN     36

#define ALIASNAME  90                   /* DBSMAILM: name used on the net  */
#define ATTR_CRASH   0x0002
#define ATTR_RECEIPT 0x1000
#define ROUTELEN   45                   /* DBSROUTE: pattern, route to     */

#define NHIDDEN     3
#define MAXAREAS  200
#define ALIASLEN  120                   /* DBSMAILM record                 */
#define ALIASUID   60                   /*   offset of the User-ID in it   */
#define FEEDLEN   208                   /* DBSAREAS record                 */
#define FEEDKEY    88                   /*   tag and address               */
#define MAXFEEDS   40
#define FWDMAX  0x6000                  /* largest message passed on       */

#define LG_AREAFIX  0x0008              /* LOGLVL: AreaFix                 */
#define LG_MISSING  0x0040              /* LOGLVL: area does not exist     */
#define LG_TOSSED   0x0800              /* LOGLVL: each message received   */
#define LG2_DUPE    0x0010              /* LOGLVL2: duplicates             */

VOID EXPORT init__dbsmail(VOID);
static INT snddbs(const CHAR *to,const struct message *bm,const CHAR *text,
               const CHAR *filatt);
static VOID dbsmail_main(VOID);

struct duperec {                        /* DBSDUPES record                 */
    SHORT seq;
    CHAR id[DBS_IDSIZ];
};

struct areabuf {
    CHAR tag[DBS_TAGSIZ];
    CHAR forum[FORNSZ];
};

HMCVFILE dbsmb;
static DFAFILE *dupbb, *aliasbb;
static CHAR prefix[4], logname[SETVSZ];
CHAR *inbound;
static CHAR baddir[DBS_PATHSIZ];
static INT loglvl, loglvl2, maxdupes;
static SHORT dupseq;
static struct dbsaka aka[DBS_MAXAKA];
static INT naka;
struct dbsnode ouradr[NZONES];          /* full form of the ZONEN entries  */
INT nouradr;
CHAR *outpkts, *outbound;
static CHAR origin[SETVSZ], tearline[SETVSZ];
static DFAFILE *routebb;
static struct exporter dbsexp;
CHAR passdir[DBS_PATHSIZ];

struct feedrec {                        /* start of a DBSAREAS record      */
    CHAR tag[DBS_TAGSIZ];
    struct dbsnode adr;
};

static DFAFILE *feedbb;
static struct dbsnode feeds[MAXFEEDS];  /* who takes this message's area   */
static INT nfeeds;
static struct dbsnode pktfrom;          /* the link that sent the packet   */
static CHAR *fwdin, *fwdout, *fwdbody;
static INT nsent;

#define ALLOWLEN  100                   /* DBSALLOW record: tag, uplink    */
#define ALLOWUPL   80
#define NALLOW     10
#define PWDLEN     18                   /* DBSPNODE: address, password     */

struct pwdrec {
    struct dbsnode adr;
    CHAR password[10];
};

static DFAFILE *allowbb, *pwdbb;
static struct dbsfixtext fixtext;
static CHAR *fixreply;

static struct dbszip *zip;
static GBOOL inunz;
static CHAR zipname[GCMAXFNM];

static struct areabuf *areabuf;
static struct dbsarea *areas;
static INT nareas;

static struct dbsmsg *msg;
static struct dbsimport *imp;
static struct message *gmsg;
static struct dbspktin pkt;
static struct pktmsghdr hdr;
static struct dbsmsgid id;
static VOID *gmework;

static FILE *fp;
static CHAR pktpath[DBS_PATHSIZ];
static CHAR pktname[GCMAXFNM];
static LONG mstart, mend;               /* current message in the packet   */
static GBOOL inimp;
static GBOOL keeppkt;                   /* something could not be saved    */
static INT ntossed, ndupes, nkept, nbad;

VOID
writetolog(const CHAR *who, const CHAR *what)
{
    FILE *lf;

    if ((lf=fopen(logname,FOPAA)) != NULL) {
        fprintf(lf,"%s %s %s:%s\n",ncdate(today()),nctime(now()),who,what);
        fclose(lf);
    }
}

GBOOL
dbsTracing(INT two,     /* TRUE for LOGLVL2, FALSE for LOGLVL */
           USHORT bit)  /* category bit */
{
    return(((two ? loglvl2 : loglvl)&bit) != 0);
}

VOID
dbsTrace(INT two,           /* TRUE for LOGLVL2, FALSE for LOGLVL */
         USHORT bit,        /* category bit */
         const CHAR *who,   /* log label */
         const CHAR *what)  /* log text */
{
    if (dbsTracing(two,bit)) {
        writetolog(who,what);
    }
}

VOID
dbsSetLevel(INT two, INT value)         /* until the settings are reread   */
{
    if (two) {
        loglvl2=value;
    }
    else {
        loglvl=value;
    }
}

static CHAR *
badpath(const CHAR *name)               /* file in the bad-packet folder   */
{
    static CHAR path[DBS_PATHSIZ];

    sprintf(path,"%s%s",baddir,name);
    return(path);
}

/*
 * tellsysop - e-mail the sysop once per area
 */
static VOID
tellsysop(const CHAR *tag)
{
    static struct message *note;
    CHAR line[DBS_TAGSIZ+2];
    CHAR text[400];
    FILE *nf;

    if ((nf=fopen(badpath("NOTIFIED.TXT"),FOPRA)) != NULL) {
        while (fgets(line,sizeof(line),nf) != NULL) {
            removeatcrlf(line);
            if (sameas(line,(CHAR *)tag)) {
                fclose(nf);
                return;
            }
        }
        fclose(nf);
    }
    if (note == NULL) {
        note=(struct message *)alczer(sizeof(struct message));
    }
    memset(note,0,sizeof(struct message));
    note->forum=EMLID;
    stzcpy(note->from,"Sysop",MAXADR);
    stzcpy(note->to,"Sysop",MAXADR);
    stzcpy(note->topic,"DBSMail: mail for an unknown area",TPCSIZ);
    sprintf(text,"Mail arrived for the echo area %.79s, which is not set up.\r"
              "\r"
              "It is being kept in UNKNOWN.PKT in the bad packet folder.\r"
              "Add the area, then move that packet back to the inbound\r"
              "folder.\r"
              "\r"
              "You will not be told about this area again.\r",tag);
    if (simpsnd(note,text,"") < 0) {
        writetolog(tag,"Could not e-mail the Sysop about this area");
    }
    else if ((nf=fopen(badpath("NOTIFIED.TXT"),FOPAA)) != NULL) {
        fprintf(nf,"%s\n",tag);
        fclose(nf);
    }
}

/*
 * savemsg - save current message for later
 */
static GBOOL
savemsg(const CHAR *file)
{
    if (dbsKeepMessage(fp,mstart,mend,badpath(file))) {
        nkept++;
        return(TRUE);
    }
    writetolog(pktname,"Could not save a message, keeping the whole packet");
    keeppkt=TRUE;
    return(FALSE);
}

static VOID
getwgareas(GBOOL trace)                 /* from the forums' echo addresses */
{                                       /* trace: log them (LOGLVL2 2048)  */
    static struct dbsecho e;
    const struct fordef *def;
    const CHAR *adr;
    GBOOL fido;
    INT i, j, n=numforums();
    USHORT fid;

    trace=trace && dbsTracing(1,0x0800);
    nareas=0;
    for (i=0 ; i < n ; i++) {
        if ((def=fiddefp(i)) == NULL) {
            continue;
        }
        fid=def->forum;
        if ((def=getdefp(fid)) == NULL || def->echoes == NULL) {
            continue;
        }
        if (trace) {
            writetolog("SCAN FORUM",def->name);
        }
        for (j=0 ; j < def->necho && nareas < MAXAREAS ; j++) {
            adr=((adr_t *)def->echoes)[j];
            fido=(GBOOL)dbsParseEcho(adr,prefix,&e);
            if (trace && *adr != '\0' && *adr != ' ') {
                writetolog(fido ? "FIDO ECHO" : "NON-FIDO ECHO",adr);
            }
            if (fido) {
                stzcpy(areabuf[nareas].tag,e.tag,DBS_TAGSIZ);
                stzcpy(areabuf[nareas].forum,def->name,FORNSZ);
                areas[nareas].tag=areabuf[nareas].tag;
                areas[nareas].forum=areabuf[nareas].forum;
                nareas++;
            }
        }
    }
}

/*
 * alias - Fido real name to BBS User-ID
 */
static VOID
alias(VOID)
{
    CHAR key[DBS_NAMESIZ];
    CHAR rec[ALIASLEN];

    memset(key,0,sizeof(key));
    stzcpy(key,msg->to,DBS_NAMESIZ-1);
    strupr(key);
    dfaSetBlk(aliasbb);
    if (dfaAcqEQ(rec,key,1)) {
        rec[ALIASUID+UIDSIZ-1]='\0';
        stzcpy(msg->to,rec+ALIASUID,DBS_NAMESIZ);
    }
    dfaRstBlk();
}

static GBOOL
seen(const CHAR *key)
{
    CHAR keybuf[DBS_IDSIZ];
    GBOOL found;

    memset(keybuf,0,sizeof(keybuf));
    stzcpy(keybuf,key,DBS_IDSIZ);
    dfaSetBlk(dupbb);
    found=dfaQueryEQ(keybuf,0);
    dfaRstBlk();
    return(found);
}

/*
 * remember - ring of the last imported IDs
 */
static VOID
remember(const CHAR *key)
{
    struct duperec rec;
    SHORT seq;
    FILE *cf;

    if (++dupseq > maxdupes || dupseq < 1) {
        dupseq=1;
    }
    seq=dupseq;
    dfaSetBlk(dupbb);
    if (dfaAcqEQ(&rec,&seq,1)) {
        memset(rec.id,0,sizeof(rec.id));
        stzcpy(rec.id,key,DBS_IDSIZ);
        dfaUpdateDup(&rec);
    }
    else {
        memset(&rec,0,sizeof(rec));
        rec.seq=seq;
        stzcpy(rec.id,key,DBS_IDSIZ);
        dfaInsertDup(&rec);
    }
    dfaRstBlk();
    if ((cf=fopen("DBSDUPES.DA2",FOPWB)) != NULL) {
        fwrite(&dupseq,sizeof(dupseq),1,cf);
        fclose(cf);
    }
}

static GBOOL
sameadr(const struct dbsnode *a, const struct dbsnode *b)
{
    return(a->net == b->net && a->node == b->node && a->point == b->point);
}

static GBOOL gateway=FALSE;             /* the post is from an MHS file    */

/*
 * ourfor - our address used in a zone
 */
static const struct dbsnode *
ourfor(INT zone)
{
    INT i;

    for (i=0 ; i < nouradr ; i++) {
        if (ouradr[i].zone == zone) {
            return(&ouradr[i]);
        }
    }
    return(&ouradr[0]);
}

static VOID
loadfeeds(const CHAR *body)             /* feeds of the "AREA:tag" line    */
{
    static CHAR rec[FEEDLEN];
    static CHAR key[FEEDKEY];
    struct feedrec *f=(struct feedrec *)rec;
    CHAR tag[DBS_TAGSIZ];
    INT i;

    nfeeds=0;
    for (body+=5 ; *body == ' ' ; body++) {
    }
    for (i=0 ; i < DBS_TAGSIZ-1 && (UCHAR)body[i] > ' ' ; i++) {
        tag[i]=body[i];
    }
    tag[i]='\0';
    memset(key,0,sizeof(key));
    strcpy(key,tag);
    dfaSetBlk(feedbb);
    if (dfaAcqLock(rec,key,0,9,0)) {    /* first record not before the tag */
        do {
            f->tag[DBS_TAGSIZ-1]='\0';
            if (!sameas(f->tag,tag)) {
                break;
            }
            feeds[nfeeds++]=f->adr;
        } while (nfeeds < MAXFEEDS && dfaAcqLock(rec,NULL,-1,6,0));
    }
    dfaRstBlk();
}

static VOID
stamp(struct dbsstamp *when)
{
    USHORT d=today(), t=now();

    when->year=ddyear(d);
    when->month=ddmon(d);
    when->day=ddday(d);
    when->hour=dthour(t);
    when->minute=dtmin(t);
    when->second=dtsec(t);
}

static GBOOL
sendnext(const struct dbsnode *from,  /* our address */
         const struct dbsnode *to,    /* next system */
         UINT len)                    /* bytes of the message in fwdout */
{
    CHAR name[DBS_PKTNAMSIZ];
    CHAR path[DBS_PATHSIZ];
    struct dbsstamp when;
    CHAR pw[11];

    mailname2(to,name);
    sprintf(path,"%s%s",passdir,name);
    stamp(&when);
    dbsLinkPassword(to,pw);
    if (dbsAppendPacket(path,from,to,&when,pw,fwdout,len)) {
        nsent++;
        if (dbsTracing(0,0x2000)) {     /* where it went                   */
            CHAR line[64];

            sprintf(line,"%u:%u/%u.%u in %.12s",to->zone,to->net,to->node,
                  to->point,name);
            writetolog("Routed to",line);
        }
        return(TRUE);
    }
    writetolog("Tossing","ERROR WITH PASSTHRU APPEND OPEN!");
    return(FALSE);
}

static INT
findroute(const struct dbsnode *pat,  /* address or pattern to look up */
          struct dbsnode *to)         /* route out */
{
    static CHAR rec[ROUTELEN];
    static struct dbsnode key;
    INT found;

    key=*pat;
    dfaSetBlk(routebb);
    if ((found=dfaAcqEQ(rec,&key,0)) != 0) {
        memcpy(to,rec+sizeof(struct dbsnode),sizeof(struct dbsnode));
    }
    dfaRstBlk();
    return(found);
}

/*
 * recflavor - flavor of one route record
 */
static INT
recflavor(const CHAR *rec,  /* route record */
          UINT *start,      /* start of its hours out */
          UINT *end,        /* end of its hours out */
          INT *max)         /* most messages out */
{
    *max=*(const USHORT *)(rec+19);
    *start=*(const USHORT *)(rec+23);
    *end=*(const USHORT *)(rec+25);
    return(dbsFlavor(rec+16));
}


/*
 * dbsRouteFlavor - a record for the system itself,
 */
INT
dbsRouteFlavor(const struct dbsnode *hop, /* else the most eager route */
               UINT *start,             /* that sends mail to it */
               UINT *end,
               INT *max)
{
    static CHAR rec[ROUTELEN];
    static struct dbsnode key;
    static const INT rank[]={0,1,4,2,3}; /* hold, normal, special, crash */
    UINT s, e;
    INT flavor=0, f, m;
    GBOOL found;

    key=*hop;
    dfaSetBlk(routebb);
    if (dfaAcqEQ(rec,&key,0)) {
        flavor=recflavor(rec,start,end,max);
    }
    else {
        for (found=dfaAcqLO(rec,0) ; found ;
            found=dfaAcqLock(rec,NULL,-1,6,0)) {
            if (memcmp(rec+sizeof(struct dbsnode),hop,sizeof(*hop)) == 0) {
                f=recflavor(rec,&s,&e,&m);
                if (rank[f] > rank[flavor]) {
                    flavor=f;
                    *start=s;
                    *end=e;
                    *max=m;
                }
            }
        }
    }
    dfaRstBlk();
    return(flavor);
}

/*
 * rawmessage - current message to fwdin
 */
static UINT
rawmessage(UINT *textat)                /*   returns 0 if it can't be done */
{
    LONG here=ftell(fp);
    UINT len, at, field;
    GBOOL ok;

    if (mend-mstart >= FWDMAX) {
        return(0);
    }
    len=(UINT)(mend-mstart);
    ok=fseek(fp,mstart,SEEK_SET) == 0 && fread(fwdin,1,len,fp) == len;
    fseek(fp,here,SEEK_SET);
    if (!ok) {
        return(0);
    }
    fwdin[len]='\0';
    for (at=14, field=0 ; field < 4 && at < len ; at++) {
        if (fwdin[at] == '\0') {
            field++;
        }
    }
    *textat=at;
    return(field == 4 ? len : 0);
}

/*
 * forwardecho - pass echomail on to the feeds
 */
static VOID
forwardecho(VOID)
{
    static struct dbsnode add[MAXFEEDS+NZONES+1];
    const struct dbsnode *us;
    struct pktmsghdr *out=(struct pktmsghdr *)fwdout;
    UINT at, len;
    LONG body;
    INT i, n, sent=nsent;

    if (nfeeds == 0) {
        return;
    }
    if (rawmessage(&at) == 0) {
        writetolog(pktname,"Message too long to pass on, keeping the packet");
        keeppkt=TRUE;
        return;
    }
    us=ourfor(pktfrom.zone);
    n=0;
    add[n++]=pktfrom;
    for (i=0 ; i < nfeeds ; i++) {
        add[n++]=feeds[i];
    }
    for (i=0 ; i < nouradr ; i++) {
        if (ouradr[i].zone == us->zone) {
            add[n++]=ouradr[i];
        }
    }
    body=dbsSeenByUpdate(fwdin+at,add,n,us,fwdbody,FWDMAX);
    if (body < 0 || at+body+1 >= FWDMAX) {
        writetolog(pktname,"Message too long to pass on, keeping the packet");
        keeppkt=TRUE;
        return;
    }
    for (i=0 ; i < nfeeds ; i++) {
        if (sameadr(&feeds[i],&pktfrom)
         || ouraddress(aka,naka,feeds[i].net,feeds[i].node)
           && feeds[i].point == 0
         || feeds[i].point == 0
           && sbexist(fwdin+at,feeds[i].net,feeds[i].node)) {
            continue;
        }
        us=ourfor(feeds[i].zone);
        memcpy(fwdout,fwdin,at);
        out->orignode=us->node;
        out->orignet=us->net;
        out->destnode=feeds[i].node;
        out->destnet=feeds[i].net;
        out->attr=out->cost=0;
        memcpy(fwdout+at,fwdbody,(UINT)body+1);
        len=at+(UINT)body+1;
        if (!sendnext(us,&feeds[i],len)) {
            keeppkt=TRUE;
        }
    }
    if (nsent > sent && (loglvl&LG_TOSSED)) {
        writetolog(msg->subj,"passed on");
    }
}

/*
 * forwardnet - netmail for another system
 */
static GBOOL
forwardnet(VOID)
{
    struct dbsnode to;
    const struct dbsnode *us;
    struct dbsstamp when;
    const CHAR *k;
    UINT at, len, z, n, f;

    if ((len=rawmessage(&at)) == 0 || len+100 >= FWDMAX) {
        return(FALSE);
    }
    to.zone=pkt.destzone;
    to.net=hdr.destnet;
    to.node=hdr.destnode;
    to.point=0;
    if ((k=strstr(fwdin+at,"\001INTL ")) != NULL
     && sscanf(k+6,"%u:%u/%u",&z,&n,&f) == 3) {
        to.zone=(USHORT)z;
    }
    if ((k=strstr(fwdin+at,"\001TOPT ")) != NULL) {
        to.point=(USHORT)atoi(k+6);
    }
    us=ourfor(to.zone);
    stamp(&when);
    len=at+strlen(fwdin+at);
    memcpy(fwdout,fwdin,len);           /* addresses stay as they were     */
    len+=dbsprintf(fwdout+len,FWDMAX-len,"\001Via %u:%u/%u @%04d%02d%02d.%02d%02d%02d DBSMail "
              VERSION "\r",us->zone,us->net,us->node,when.year,when.month,
              when.day,when.hour,when.minute,when.second)+1;
    {
        struct dbsnode hop;

        findrouteaddress(&hop,&to,findroute);
        if (((struct pktmsghdr *)fwdin)->attr&ATTR_CRASH) {
            dbsCrash(&hop);
        }
        return(sendnext(us,&hop,len));
    }
}


/*
 * netmail - netmail written by us
 */
static GBOOL
netmail(const struct dbsnode *to,
        const CHAR *toname,
        const CHAR *subject,
        const CHAR *text)
{
    struct pktmsghdr *out=(struct pktmsghdr *)fwdout;
    const struct dbsnode *us=ourfor(to->zone);
    struct dbsstamp when;
    static const CHAR *mon="JanFebMarAprMayJunJulAugSepOctNovDec";
    UINT len=14;

    stamp(&when);
    out->type=2;
    out->orignode=us->node;
    out->destnode=to->node;
    out->orignet=us->net;
    out->destnet=to->net;
    out->attr=ATTR_PRIVATE;
    out->cost=0;
    len+=dbsprintf(fwdout+len,FWDMAX-len,"%02d %.3s %02d  %02d:%02d:%02d",when.day,
              mon+(when.month-1)*3,when.year%100,when.hour,when.minute,
              when.second)+1;
    len+=dbsprintf(fwdout+len,FWDMAX-len,"%.35s",toname)+1;
    len+=dbsprintf(fwdout+len,FWDMAX-len,"AreaFix")+1;
    len+=dbsprintf(fwdout+len,FWDMAX-len,"%.70s",subject)+1;
    len+=dbsprintf(fwdout+len,FWDMAX-len,"\001INTL %u:%u/%u %u:%u/%u\r"
              "\001MSGID: %u:%u/%u %04x%04x\r",to->zone,to->net,to->node,
              us->zone,us->net,us->node,us->zone,us->net,us->node,
              today(),now()+nsent);
    if (len+strlen(text)+1 >= FWDMAX) {
        return(FALSE);
    }
    len+=dbsprintf(fwdout+len,FWDMAX-len,"%s",text)+1;
    return(sendnext(us,to,len));
}


/*
 * feedkey - find one feed record
 */
static GBOOL
feedkey(const CHAR *tag,            /* echo tag */
        const struct dbsnode *adr,  /* system fed */
        CHAR *rec)                  /* record out */
{
    static CHAR key[FEEDKEY];
    struct feedrec *k=(struct feedrec *)key;

    memset(key,0,sizeof(key));
    stzcpy(k->tag,tag,DBS_TAGSIZ);
    k->adr=*adr;
    return(dfaAcqEQ(rec,key,0));
}

static INT
fixconnected(const CHAR *tag, const struct dbsnode *adr)
{
    static CHAR rec[FEEDLEN];
    INT found;

    dfaSetBlk(feedbb);
    found=feedkey(tag,adr,rec);
    dfaRstBlk();
    return(found);
}

static INT
fixconnect(const CHAR *tag, const struct dbsnode *adr)
{
    static CHAR rec[FEEDLEN];
    struct feedrec *f=(struct feedrec *)rec;
    INT ok;

    memset(rec,0,sizeof(rec));
    stzcpy(f->tag,tag,DBS_TAGSIZ);
    f->adr=*adr;
    dfaSetBlk(feedbb);
    ok=dfaInsertDup(rec);
    dfaRstBlk();
    if (ok && (loglvl&LG_AREAFIX)) {
        writetolog("AREAFIX Feed added",tag);
    }
    return(ok);
}

static INT
fixdisconnect(const CHAR *tag, const struct dbsnode *adr)
{
    static CHAR rec[FEEDLEN];
    INT ok;

    dfaSetBlk(feedbb);
    if ((ok=feedkey(tag,adr,rec)) != 0) {
        dfaDelete();
    }
    dfaRstBlk();
    if (ok && (loglvl&LG_AREAFIX)) {
        writetolog("AREAFIX Feed removed",tag);
    }
    return(ok);
}

static INT
fixallowed(const CHAR *tag,  /* echo tag */
           CHAR *uplink)     /* its uplink out */
{
    static CHAR rec[ALLOWLEN];
    static CHAR key[FEEDKEY];
    INT found;

    memset(key,0,sizeof(key));
    stzcpy(key,tag,30);
    dfaSetBlk(allowbb);
    if ((found=dfaAcqEQ(rec,key,0)) != 0) {
        rec[ALLOWLEN-1]='\0';
        stzcpy(uplink,rec+ALLOWUPL,ALLOWLEN-ALLOWUPL < DBS_UPLSIZ
                             ? ALLOWLEN-ALLOWUPL : DBS_UPLSIZ);
    }
    dfaRstBlk();
    return(found);
}

static INT
fixcarried(const CHAR *tag)
{
    static CHAR line[DBS_TAGSIZ+8];
    INT i, n=nfeeds;
    INT found;

    for (i=0 ; i < nareas ; i++) {
        if (sameas(areas[i].tag,(CHAR *)tag)) {
            return(1);
        }
    }
    sprintf(line,"AREA:%.79s",tag);
    loadfeeds(line);
    found=nfeeds > 0;
    nfeeds=n;
    return(found);
}

static VOID
fixaskuplink(const CHAR *tag,     /* echo tag */
             const CHAR *uplink)  /* uplink, "zone:net/node" */
{
    struct dbsnode up;
    struct pwdrec pw;
    CHAR body[DBS_TAGSIZ+12];
    UINT z, n, f;
    CHAR subject[11];

    if (sscanf(uplink,"%u:%u/%u",&z,&n,&f) != 3) {
        return;
    }
    up.zone=(USHORT)z;
    up.net=(USHORT)n;
    up.node=(USHORT)f;
    up.point=0;
    memset(&pw,0,sizeof(pw));
    dfaSetBlk(pwdbb);
    if (dfaAcqEQ(&pw,&up,0)) {
        stzcpy(subject,pw.password,sizeof(subject));
    }
    else {
        subject[0]='\0';
    }
    dfaRstBlk();
    sprintf(body,"+%.79s\r---\r",tag);
    netmail(&up,"AreaFix",subject,body);
    fixconnect(tag,&up);                /* so that it flows both ways      */
}

static VOID
fixlist(const struct dbsnode *adr,  /* the requesting node */
        CHAR *out,                  /* list of its echoes out */
        UINT size)                  /* room in it */
{
    static CHAR rec[FEEDLEN];
    static CHAR key[FEEDKEY];
    struct feedrec *f=(struct feedrec *)rec;
    UINT len=0;

    out[0]='\0';
    dfaSetBlk(feedbb);
    memset(key,0,sizeof(key));
    if (dfaAcqLock(rec,key,0,9,0)) {    /* from the first record           */
        do {
            f->tag[DBS_TAGSIZ-1]='\0';
            if (f->adr.zone == adr->zone && sameadr(&f->adr,adr)
             && len+strlen(f->tag)+2 < size) {
                len+=dbsprintf(out+len,size-len,"%s\r",f->tag);
            }
        } while (dfaAcqLock(rec,NULL,-1,6,0));
    }
    dfaRstBlk();
}

static const struct dbsfixops fixops={
    fixallowed,fixcarried,fixconnected,fixconnect,fixdisconnect,
    fixaskuplink,fixlist
};

static VOID
areafix(VOID)                           /* netmail to AreaFix from a link  */
{
    struct dbsnode from;
    struct pwdrec pw;
    CHAR line[120];
    UINT at;
    INT rc;

    if (hdr.orignet != pktfrom.net || hdr.orignode != pktfrom.node
     || rawmessage(&at) == 0) {
        sprintf(line,"%u/%u != %u/%u, request not processed",hdr.orignet,
              hdr.orignode,pktfrom.net,pktfrom.node);
        writetolog("AREAFIX",line);
        savemsg("AREAFIX.PKT");
        return;
    }
    from=pktfrom;
    memset(&pw,0,sizeof(pw));
    dfaSetBlk(pwdbb);
    dfaAcqEQ(&pw,&from,0);
    dfaRstBlk();
    stzcpy(line,pw.password,sizeof(pw.password)+1);
    dbsTrace(0,0x0080,"AREAFIX request from",msg->from);
    rc=dbsFix(msg->subj,fwdin+at,line,&from,&fixtext,&fixops,fixreply);
    sprintf(line,"%s %u:%u/%u.%u",rc == DBSFIX_BADPASS ? "BAD PASSWORD:"
          : "Processed request from",from.zone,from.net,from.node,
          from.point);
    if (loglvl&(LG_AREAFIX|4)) {
        writetolog("AREAFIX",line);
    }
    if (!netmail(&from,msg->from,"DBSFix request",fixreply)) {
        keeppkt=TRUE;
    }
    remember(id.key);
}

static VOID
endpacket(VOID)
{
    CHAR moved[DBS_PATHSIZ];
    CHAR sum[100];

    fclose(fp);
    fp=NULL;
    if (nbad > 0 || keeppkt) {
        if (dbsQuarantine(pktpath,baddir,moved)) {
            writetolog("Packet moved to",moved);
        }
        else {
            writetolog("Could not move packet",pktpath);
        }
    }
    else {
        unlink(pktpath);
    }
    sprintf(sum,"%d tossed, %d sent on, %d duplicate, %d saved for later, "
          "%d damaged",ntossed,nsent,ndupes,nkept,nbad);
    writetolog(pktname,sum);
}

static GBOOL
ourpacket(const UCHAR *ph)              /* addressed to one of our nodes?  */
{
    return((GBOOL)ouraddress(aka,naka,*(const SHORT *)(ph+22),
                     *(const SHORT *)(ph+2)));
}

static VOID
badbundle(const CHAR *why)              /* keep what cannot be unpacked    */
{
    CHAR path[DBS_PATHSIZ];
    CHAR what[GCMAXFNM+40];
    CHAR dir[DBS_PATHSIZ];
    CHAR moved[DBS_PATHSIZ];

    sprintf(path,"%s\\%s",inbound,zipname);
    sprintf(dir,"%s\\BADARC",inbound);
    mkdir(dir);
    strcat(dir,"\\");
    if (why == NULL) {
        why=dbsZipWhat(path);
    }
    sprintf(what,"%s (%.30s)",zipname,why);
    writetolog("DBSUnzip can't unpack",what);
    if (!dbsQuarantine(path,dir,moved)) {
        writetolog("Could not move",path);
    }
}

/*
 * openbundle - start on a waiting mail bundle
 */
static GBOOL
openbundle(VOID)
{
    static const CHAR *days[]={"SU","MO","TU","WE","TH","FR","SA"};
    struct ffblk fb;
    CHAR spec[DBS_PATHSIZ];
    CHAR path[DBS_PATHSIZ];
    GBOOL found;
    INT i;

    for (i=0 ; i < 7 ; i++) {
        sprintf(spec,"%s\\*.%s?",inbound,days[i]);
        for (found=fnd1st(&fb,spec,0) ; found ; found=fndnxt(&fb)) {
            stzcpy(zipname,fb.ff_name,GCMAXFNM);
            sprintf(path,"%s\\%s",inbound,zipname);
            if (dbsZipOpen(zip,path)) {
                inunz=TRUE;
                writetolog("Unzip Started!",zipname);
                return(TRUE);
            }
            /* a bundle ends in a digit; leave other files alone */
            if (isdigit(zipname[strlen(zipname)-1])) {
                badbundle(NULL);
                return(TRUE);
            }
        }
    }
    return(FALSE);
}

static VOID
unzipstep(VOID)                         /* one packet of the bundle        */
{
    CHAR dir[DBS_PATHSIZ];
    INT rc;

    sprintf(dir,"%s\\",inbound);
    if ((rc=dbsZipNext(zip,dir)) == 1) {
        dbsTrace(0,0x4000,"Unpacked a file from",zipname);
        return;
    }
    inunz=FALSE;
    dbsZipClose(zip);
    if (rc < 0) {
        badbundle("damaged, or method unsupported");
    }
    else {
        sprintf(dir,"%s\\%s",inbound,zipname);
        unlink(dir);
    }
}

/*
 * openpacket - open the next waiting packet
 */
static GBOOL
openpacket(VOID)
{
    struct ffblk fb;
    UCHAR ph[DBS_PKTHDR];
    CHAR spec[DBS_PATHSIZ];
    CHAR refused[DBS_PATHSIZ];

    sprintf(spec,"%s\\*.PKT",inbound);
    if (!fnd1st(&fb,spec,0)) {
        return(FALSE);
    }
    stzcpy(pktname,fb.ff_name,GCMAXFNM);
    sprintf(pktpath,"%s\\%s",inbound,pktname);
    if ((fp=fopen(pktpath,FOPRB)) == NULL) {
        return(FALSE);
    }
    ntossed=ndupes=nkept=nbad=nsent=0;
    keeppkt=FALSE;
    if (fread(ph,1,DBS_PKTHDR,fp) != DBS_PKTHDR) {
        nbad=1;
        endpacket();
        return(TRUE);
    }
    if (!ourpacket(ph)) {
        fclose(fp);
        fp=NULL;
        writetolog(pktname,"Packet not to us");
        stzcpy(refused,pktpath,DBS_PATHSIZ);
        refused[strlen(refused)-1]='X';
        if (rename(pktpath,refused) != 0) {
            dbsQuarantine(pktpath,baddir,refused);
        }
        return(TRUE);
    }
    pkt.origzone=*(WIRE16 *)(ph+46);
    pkt.destzone=*(WIRE16 *)(ph+48);
    pkt.origpoint=*(WIRE16 *)(ph+50);
    pkt.destpoint=*(WIRE16 *)(ph+52);
    pktfrom.zone=pkt.origzone;
    pktfrom.net=*(WIRE16 *)(ph+20);
    pktfrom.node=*(WIRE16 *)(ph);
    pktfrom.point=pkt.origpoint;
    getwgareas(FALSE);
    writetolog("Start tossing",pktname);
    return(TRUE);
}

/*
 * announce - tell the addressee if on-line
 */
static VOID
announce(VOID)
{
    if (onsys(gmsg->to)) {
        setmbk(dbsmb);
        if (gmsg->forum == EMLID) {
            prfmlt(DBSEML,gmsg->from);
        }
        else {
            prfmlt(DBSFRM,gmsg->from,getfnm(gmsg->forum));
        }
        injoth();
        rstmbk();
    }
}

/*
 * nextmessage - handle one message of the packet
 */
static VOID
nextmessage(VOID)
{
    struct dbstossctx ctx;
    CHAR line[200];
    INT rc;

    mstart=ftell(fp);
    rc=readnextmessage(fp,&pkt,&hdr,msg);
    if (pkt.truncated || (rc != DBSRD_END && feof(fp))) {
        nbad++;                         /* keep all of a cut-off packet    */
        writetolog(pktname,"Packet is cut short");
        endpacket();
        return;
    }
    if (rc == DBSRD_END) {
        endpacket();
        return;
    }
    if (rc == DBSRD_BAD) {
        nbad++;
        writetolog(pktname,"Damaged message");
        if (!dbsResync(fp,mstart+2)) {
            endpacket();
        }
        return;
    }
    mend=ftell(fp);
    dbsMessageId(pkt.rawtext,msg,&id);
    if (dbsTracing(1,0x0002)) {         /* DBSMAIL.DB4, as before          */
        FILE *db;

        if ((db=fopen("DBSMAIL.DB4",FOPAA)) != NULL) {
            fprintf(db,"FILE %s\nMSG ID: %s\n",pktname,id.key);
            fclose(db);
        }
    }
    if (!sameto("AREA:",pkt.rawtext)) {
        if (sameas(msg->to,"AREAFIX") || sameas(msg->to,"DBSFIX")) {
            if (!ouraddress(aka,naka,hdr.destnet,hdr.destnode)) {
                savemsg("AREAFIX.PKT");
            }
            else if (seen(id.key)) {
                ndupes++;
            }
            else {
                areafix();
            }
            return;
        }
        if (!ouraddress(aka,naka,hdr.destnet,hdr.destnode)) {
            if (seen(id.key)) {
                ndupes++;
            }
            else if (forwardnet()) {
                remember(id.key);
            }
            else {
                savemsg("FORWARD.PKT");
            }
            return;
        }
    }
    if (seen(id.key)) {
        ndupes++;
        if (loglvl2&LG2_DUPE) {
            writetolog("Dupe Message found",id.key);
        }
        return;
    }
    nfeeds=0;
    if (sameto("AREA:",pkt.rawtext) && !(hdr.attr&ATTR_PRIVATE)) {
        loadfeeds(pkt.rawtext);
    }
    alias();
    ctx.areas=areas;
    ctx.nareas=nareas;
    ctx.prefix=prefix;
    if (!sameto("AREA:",pkt.rawtext) && sameas(id.sender,"NOT-ON-FILE")) {
        dbsNetmailSender(pkt.rawtext,&hdr,pkt.origzone != 0
                         ? pkt.origzone : ourfor(0)->zone,id.sender);
    }
    ctx.origadr=id.sender;
    ctx.inbound=inbound;
    if (!dbsPrepareImport(msg,&hdr,&ctx,imp)) {
        if (nfeeds > 0) {               /* an area we only pass on         */
            forwardecho();
            if (!keeppkt) {
                remember(id.key);
            }
            return;
        }
        if (loglvl&LG_MISSING) {
            writetolog(imp->area,"Does not exist.");
        }
        if (savemsg("UNKNOWN.PKT")) {
            tellsysop(imp->area);
        }
        return;
    }
    memset(gmsg,0,sizeof(struct message));
    gmsg->forum=imp->echo ? getfid(imp->area) : EMLID;
    if (imp->echo && gmsg->forum == EMLID) {
        writetolog(imp->area,"Does not exist.");
        savemsg("UNKNOWN.PKT");
        return;
    }
    if (!imp->echo && !uidxst(imp->to)) {
        sprintf(line,"E-Mail ID does not exist. (%.100s)",imp->to);
        writetolog("Delivery",line);
        savemsg("FAILED.PKT");
        return;
    }
    stzcpy(gmsg->from,imp->from,MAXADR);
    stzcpy(gmsg->to,imp->to,MAXADR);
    stzcpy(gmsg->topic,imp->topic,TPCSIZ);
    stzcpy(gmsg->attname,imp->attname,sizeof(gmsg->attname));
    gmsg->flags=imp->flags;
    if (loglvl&LG_TOSSED) {
        sprintf(line,imp->echo ? "forum message from %.36s @ %.34s"
                          : "received a netmail from %.36s @ %.34s",
              msg->from,id.sender);
        writetolog(msg->to,line);
    }
    inigmerq(gmework);
    inimp=TRUE;
}

static VOID                             /* one step of impmsg()            */
import(VOID)
{
    CHAR line[160];
    INT gst;

    gst=impmsg(gmework,gmsg,imp->text,imp->filatt);
    if (gst == GMEAGAIN) {
        return;
    }
    inimp=FALSE;
    if (gst == GMEOK || gst == GMEAFWD) {
        ntossed++;
        remember(id.key);
        forwardecho();
        announce();
        return;
    }
    if (gst == GMEDUP) {
        ndupes++;
        remember(id.key);
        writetolog("GME ERROR","Global ID already exist.");
        return;
    }
    if (gst == GMERRG) {             /* forum ID not valid              */
        sprintf(line,"Forum ID does not exist. (%.100s)",gmsg->to);
    }
    else if (gst == GMENFND && !imp->echo) {
        sprintf(line,"E-Mail ID does not exist. (%.100s)",gmsg->to);
    }
    else {
        sprintf(line,"Message could not be imported (%d, %.100s)",
              gst,gmsg->to);
    }
    writetolog("Delivery",line);
    savemsg("FAILED.PKT");
}

static GBOOL                            /* one piece of work; FALSE = none */
tossstep(VOID)
{
    if (inimp) {
        import();
    }
    else if (fp != NULL) {
        nextmessage();
    }
    else if (inunz) {
        unzipstep();
    }
    else {
        return(openpacket() || openbundle());
    }
    return(TRUE);
}

static LONG busyms, idlems;             /* CHEAT 3 and 4: until restart    */
static ULONG permsec;                   /* hrtval() counts per millisecond */

VOID
dbsSpeed(GBOOL idle,  /* TRUE: the rate when idle; FALSE: when busy */
         LONG ms)     /* milliseconds a cycle */
{
    *(idle ? &idlems : &busyms)=ms;
}

static VOID
dbsmail_main(VOID)
{
    static ULONG last;
    static GBOOL started;
    ULONG now=hrtval(), budget;
    UINT delay=1;
    LONG ms;
    INT i;

    if (!started) {                     /* once after start-up, as 2.10a   */
        started=TRUE;
        getwgareas(TRUE);
    }

    if (last != 0) {                    /* measured over each one second   */
        ULONG one=(now-last)/1000L;

        if (one != 0) {                 /* a running average               */
            permsec=permsec ? (permsec*7+one)/8 : one;
        }
    }
    for (i=0 ; i < nterms && usroff(i)->usrcls <= VACANT ; i++) {
    }
    ms=i < nterms ? (busyms ? busyms : atol(dbsOpt(38))) /* MAXTIMER    */
               : (idlems ? idlems : atol(dbsOpt(39))); /* NONTIMER    */
    budget=permsec*(ULONG)ms;
    now=hrtval();
    for (i=0 ; i < 200 ; i++) {
        if (!tossstep()) {
            delay=5;
            break;
        }
        if (hrtval()-now >= budget) {
            break;
        }
    }
    last=delay == 1 ? now : 0;
    rtkick(delay,dbsmail_main);
}

ULONG
dbsSerial(VOID)                         /* never the same MSGID twice      */
{
    static ULONG last;
    ULONG t=(ULONG)time(NULL);

    last=t > last ? t : last+1;
    return(last);
}

/*
 * netname - the sender's name on the net
 */
static VOID
netname(const CHAR *uid,  /* User-ID */
        CHAR *name)       /* name used on the net out (DBS_NAMSIZ) */
{
    CHAR key[DBS_NAMESIZ];
    CHAR rec[ALIASLEN];

    memset(key,0,sizeof(key));
    stzcpy(key,uid,UIDSIZ);
    strupr(key);
    stzcpy(name,uid,DBS_NAMSIZ);
    dfaSetBlk(aliasbb);
    if (dfaAcqEQ(rec,key,0)) {
        rec[ALIASLEN-1]='\0';
        if (rec[ALIASNAME] != '\0') {
            stzcpy(name,rec+ALIASNAME,ALIASLEN-ALIASNAME);
        }
    }
    dfaRstBlk();
}

/*
 * useridok - ZONENxx "...,Y": User-IDs may go
 */
static GBOOL
useridok(USHORT zone)
{
    const CHAR *z, *p;
    INT i;

    for (i=0 ; i < NZONES ; i++) {
        z=dbsOpt(ZONEN01+i);
        if (atoi(z) == (INT)zone && (p=strrchr(z,',')) != NULL) {
            return(toupper(p[1]) == 'Y');
        }
    }
    return(FALSE);
}


/*
 * exportecho - a forum post, to every feed
 */
static INT
exportecho(const CHAR *to,              /* "TAG ouraddress [N]" */
           struct dbsoutmsg *m)
{
    static struct dbsecho echo;
    static struct dbsnode add[MAXFEEDS+NZONES];
    static CHAR line[DBS_TAGSIZ+MAXADR];
    static struct dbsmsgid ownid;
    static CHAR alname[DBS_NAMSIZ];
    struct pktmsghdr *out=(struct pktmsghdr *)fwdout;
    const struct dbsnode *us;
    UINT at;
    LONG body;
    INT i, n;

    sprintf(line,"%.3s:%.150s",prefix,to);
    if (!dbsParseEcho(line,prefix,&echo)) {
        return(GMEERR);
    }
    if (!nodeaddress(echo.ouradr,&m->from)) {
        m->from=ouradr[0];
    }
    if (!echo.noalias) {
        netname(m->fromname,alname);
        m->fromname=alname;
    }
    m->area=echo.tag;
    dbsTrace(0,0x0010,"Exporting for area",echo.tag);
    if (dbsCompose(m,fwdin,FWDMAX,&at) == 0) {
        writetolog(echo.tag,"Message too long to send");
        return(GMEERR);
    }
    dbsMessageId(fwdin+at,NULL,&ownid);
    remember(ownid.key);                /* so it is not imported on return */
    sprintf(line,"AREA:%.79s",echo.tag);
    loadfeeds(line);
    if (nfeeds == 0) {
        return(GMEOK);
    }
    n=0;
    us=ourfor(m->from.zone);
    for (i=0 ; i < nfeeds ; i++) {
        add[n++]=feeds[i];
    }
    for (i=0 ; i < nouradr ; i++) {
        if (ouradr[i].zone == us->zone) {
            add[n++]=ouradr[i];
        }
    }
    body=dbsSeenByUpdate(fwdin+at,add,n,&m->from,fwdbody,FWDMAX);
    if (body < 0 || at+body+1 >= FWDMAX) {
        writetolog(echo.tag,"Message too long to send");
        return(GMEERR);
    }
    for (i=0 ; i < nfeeds ; i++) {
        us=ourfor(feeds[i].zone);
        memcpy(fwdout,fwdin,at);
        out->orignode=us->node;
        out->orignet=us->net;
        out->destnode=feeds[i].node;
        out->destnet=feeds[i].net;
        memcpy(fwdout+at,fwdbody,(UINT)body+1);
        if (!sendnext(us,&feeds[i],at+(UINT)body+1)) {
            return(GMEERR);
        }
    }
    dbsTrace(0,gateway ? 0x0002 : 0x0001,"Posted a message in area",echo.tag);
    dbsTrace(0,0x0002,"Posted by",m->fromname);
    return(GMEOK);
}


/*
 * dbsPostStored - netmail from a *.MSG file
 */
GBOOL
dbsPostStored(const struct dbsstored *m,  /* message header */
              const CHAR *text)           /* message text */
{
    struct pktmsghdr *out=(struct pktmsghdr *)fwdout;
    const struct dbsnode *us=ourfor(m->dest.zone);
    struct dbsnode hop;
    UINT len=14;

    out->type=2;
    out->orignode=m->orig.net != 0 ? m->orig.node : us->node;
    out->orignet=m->orig.net != 0 ? m->orig.net : us->net;
    out->destnode=m->dest.node;
    out->destnet=m->dest.net;
    out->attr=(m->attr&(ATTR_CRASH|ATTR_FILE|ATTR_RECEIPT))|ATTR_PRIVATE;
    out->cost=0;
    len+=dbsprintf(fwdout+len,FWDMAX-len,"%.19s",m->date)+1;
    len+=dbsprintf(fwdout+len,FWDMAX-len,"%.35s",m->to)+1;
    len+=dbsprintf(fwdout+len,FWDMAX-len,"%.35s",m->from)+1;
    len+=dbsprintf(fwdout+len,FWDMAX-len,"%.71s",m->subject)+1;
    if (strstr(text,"\001INTL ") == NULL) {
        len+=dbsprintf(fwdout+len,FWDMAX-len,"\001INTL %u:%u/%u %u:%u/%u\r",m->dest.zone,
                  m->dest.net,m->dest.node,us->zone,out->orignet,
                  out->orignode);
    }
    if (len+strlen(text)+1 >= FWDMAX) {
        return(FALSE);
    }
    len+=dbsprintf(fwdout+len,FWDMAX-len,"%s",text)+1;
    findrouteaddress(&hop,&m->dest,findroute);
    if ((m->attr&ATTR_FILE) && *m->subject != '\0') {
        CHAR name[DBS_PKTNAMSIZ], list[DBS_PATHSIZ];
        const CHAR *p=strrchr(m->subject,'\\');
        FILE *lf;

        mailname2(&hop,name);
        sprintf(list,"%.100s\\%s",outbound,name);
        if ((lf=fopen(list,FOPAA)) != NULL) {
            fprintf(lf,"K%s AS %.12s\n",m->subject,
                  p == NULL ? m->subject : p+1);
            fclose(lf);
        }
    }
    if (!sendnext(us,&hop,len)) {
        return(FALSE);
    }
    if (m->attr&ATTR_CRASH) {
        dbsCrash(&hop);
    }
    return(TRUE);
}


/*
 * exportnet - e-mail to "Name@z:n/f"
 */
static INT
exportnet(const CHAR *to,       /* "Name@z:n/f" */
          struct dbsoutmsg *m,  /* the message */
          const CHAR *filatt,   /* attached file, or "" */
          const CHAR *attname)  /* name it is sent as */
{
    static CHAR toname[DBS_NAMSIZ];
    static CHAR name[DBS_NAMSIZ];
    CHAR path[DBS_PATHSIZ];
    CHAR pktn[DBS_PKTNAMSIZ];
    CHAR line[MAXADR+40];
    struct dbsnode hop;
    const struct dbsnode *us;
    UINT at, len;
    FILE *lf;

    if (!dbsParseDest(to,toname,&m->to)) {
        /* ALLOWNFD: other address styles go to the NONFIDO gateway */
        if (strchr(to,'@') == NULL || !sameas((CHAR *)dbsOpt(17),"YES")
         || !nodeaddress(dbsOpt(18),&m->to)) {
            return(GMEERR);
        }
        stzcpy(toname,to,DBS_NAMSIZ);
        if (strlen(to) >= DBS_NAMSIZ) {
            static CHAR gwtext[0x3000];

            sprintf(gwtext,"To: %.200s\r\r%.11000s",to,m->text);
            m->text=gwtext;
        }
    }
    if (sameas(toname,"FREQ")) {        /* a file request, not a message   */
        if (*filatt != '\0') {
            unlink(filatt);
        }
        return(dbsSendRequest(m->fromname,&m->to,m->text) ? GMEOK : GMEERR);
    }
    us=ourfor(m->to.zone);
    if (gateway && us->zone != m->to.zone) {
        writetolog(to,"No address of ours in that zone");
        return(GMEERR);
    }
    m->from=*us;
    m->toname=*toname == '\0' ? "Sysop" : toname;
    if (useridok(m->to.zone)) {
        stzcpy(name,m->fromname,DBS_NAMSIZ);
    }
    else {
        netname(m->fromname,name);
    }
    m->fromname=name;
    if (*filatt != '\0') {
        m->attr|=ATTR_FILE;
        m->subject=attname;
    }
    if ((len=dbsCompose(m,fwdin,FWDMAX,&at)) == 0) {
        writetolog(to,"Message too long to send");
        return(GMEERR);
    }
    findrouteaddress(&hop,&m->to,findroute);
    if (*filatt != '\0') {              /* list of files to send the hop   */
        mailname2(gateway ? &m->to : &hop,pktn);
        sprintf(path,"%.100s\\%s",outbound,pktn);
        if ((lf=fopen(path,FOPAA)) == NULL) {
            writetolog("FILE ATTACH ERROR",path);
            return(GMEERR);
        }
        fprintf(lf,"D%s AS %s\n",filatt,attname);
        fclose(lf);
    }
    memcpy(fwdout,fwdin,len);
    if (!sendnext(us,&hop,len)) {
        return(GMEERR);
    }
    if (m->attr&ATTR_CRASH) {
        dbsCrash(&hop);
    }
    sprintf(line,"%.200s",to);
    dbsTrace(0,gateway ? 0x0002 : 0x0001,"Posted netmail to",line);
    dbsTrace(0,0x0002,"Posted by",m->fromname);
    return(GMEOK);
}

/* an MHS file goes out the same way a BBS message does */
static const CHAR *
attnote(const struct dbsmhs *h)
{
    static CHAR noted[0x3000];

    sprintf(noted,"%.12000s\rA file has been attached to this "
          "message and the\roriginal name was %.12s. It's name "
          "now is %.12s.\r",h->body,h->attach,h->attname);
    return(noted);
}

static GBOOL
mhspost(const struct dbsmhs *h,
        const CHAR *att)                /* file to send with it, or "" */
{
    static struct message bm;
    static CHAR to[DBS_TAGSIZ+MAXADR];
    static struct dbsecho e;
    const struct fordef *def;
    FILE *f;
    INT i, j, n=numforums();
    USHORT fid;
    struct dbsnode uplink;
    CHAR path[DBS_PATHSIZ], pktn[DBS_PKTNAMSIZ];

    if (*att != '\0') {                 /* a missing file: set aside       */
        if ((f=fopen(att,FOPRB)) == NULL) {
            return(FALSE);
        }
        fclose(f);
    }
    setmem(&bm,sizeof(bm),0);
    stzcpy(bm.from,h->from[0] != '\0' ? h->from : "Gateway",UIDSIZ);
    stzcpy(bm.topic,h->subject,sizeof(bm.topic));
    if (h->addr[0] != '\0') {           /* netmail                         */
        bm.forum=EMLID;
        stzcpy(bm.to,h->to,sizeof(bm.to));
        if (*att != '\0') {
            bm.flags=FILATT;
            stzcpy(bm.attname,h->attname,sizeof(bm.attname));
        }
        sprintf(to,"%.79s@%.79s",h->to,h->addr);
        if (*att != '\0') {
            return(snddbs(to,&bm,attnote(h),att) == GMEOK);
        }
        return(snddbs(to,&bm,h->body,att) == GMEOK);
    }
    for (i=0 ; i < n ; i++) {           /* echo mail: the area's forum     */
        if ((def=fiddefp(i)) == NULL) {
            continue;
        }
        fid=def->forum;
        if ((def=getdefp(fid)) == NULL || def->echoes == NULL) {
            continue;
        }
        for (j=0 ; j < def->necho ; j++) {
            if (dbsParseEcho(((adr_t *)def->echoes)[j],prefix,&e)
             && sameas(e.tag,(CHAR *)h->to)) {
                sprintf(to,"AREA:%.79s",e.tag);
                loadfeeds(to);
                if (nfeeds == 0) {
                    return(FALSE);
                }
                uplink=feeds[0];
                sprintf(to,"%.79s %.29s %s",e.tag,e.ouradr,
                      e.noalias ? "N" : "Y");
                bm.forum=fid;
                stzcpy(bm.to,h->reply,sizeof(bm.to));
                if (*att == '\0') {
                    return(snddbs(to,&bm,h->body,"") == GMEOK);
                }
                if (snddbs(to,&bm,attnote(h),"") != GMEOK) {
                    return(FALSE);
                }
                mailname2(&uplink,pktn);
                sprintf(path,"%.100s\\%s",outbound,pktn);
                if ((f=fopen(path,FOPAA)) == NULL) {
                    writetolog("FILE ATTACH ERROR",path);
                    return(FALSE);
                }
                fprintf(f,"D%s AS %s\n",att,h->attname);
                fclose(f);
                return(TRUE);
            }
        }
    }
    return(FALSE);
}

GBOOL
makepktfrommhs(const struct dbsmhs *h,
               const CHAR *att)         /* file to send with it, or "" */
{
    static struct dbsnode held[MAXFEEDS];
    INT nheld=nfeeds;
    GBOOL rc;

    memcpy(held,feeds,sizeof(held));    /* the tosser may be mid-message   */
    gateway=TRUE;
    rc=mhspost(h,att);
    gateway=FALSE;
    memcpy(feeds,held,sizeof(feeds));
    nfeeds=nheld;
    return(rc);
}

static const CHAR *
dbshlp(VOID)
{
    const CHAR *p;

    setmbk(dbsmb);
    p=getmsg(DBSHLP);
    rstmbk();
    return(p);
}

/* logon: the no-callers window on one channel, and the logon message.
   2.10c blocked from midnight up to the start time; this is start to end. */

/*
 * dbsmailhello - TRUE: the caller was turned away
 */
GBOOL
dbsmailhello(VOID)
{
    USHORT chan, start, end, t;
    UINT ch=0;

    sscanf(dbsOpt(42),"%x",&ch);
    chan=(USHORT)ch;
    setmbk(dbsmb);
    if (chan != 0 && channel[usrnum] == chan
     && (*dbsOpt(45) == '\0' || haskey((CHAR *)dbsOpt(45)) != 1)) {
        start=dctime((CHAR *)dbsOpt(43));
        end=dctime((CHAR *)dbsOpt(44));
        t=now();
        if (start != 0xFFFFU && end != 0xFFFFU
         && (start <= end ? t >= start && t < end
                      : t >= start || t < end)) {
            byenow(260);                /* BYEBYENH                        */
            rstmbk();
            return(TRUE);
        }
    }
    if (sameas((CHAR *)dbsOpt(16),"YES")
     && (*dbsOpt(19) == '\0' || haskey((CHAR *)dbsOpt(19)) == 1)) {
        prfmsg(143);                    /* LGNMSG                          */
        outprf(usrnum);
    }
    rstmbk();
    return(FALSE);
}

static GBOOL
valaddr(const CHAR *addr)
{
    return(sameas((CHAR *)addr,"HATCH") || isvalfido(addr)
          || (strchr(addr,'@') != NULL && sameas((CHAR *)dbsOpt(17),"YES")));
}

static const CHAR *
attdbs(const CHAR *to, const struct message *m)
{
    static CHAR path[DBS_PATHSIZ];

    (VOID)to;
    (VOID)m;
    sprintf(path,"%.100s\\%08lX.ATT",outbound,dbsSerial());
    return(path);
}


/*
 * snddbs - the engine's "send this" call
 */
static INT
snddbs(const CHAR *to,            /* "Name@z:n/f" or a forum feed */
       const struct message *bm,  /* the engine message */
       const CHAR *text,          /* message text */
       const CHAR *filatt)        /* attached file, or "" */
{
    static struct dbsoutmsg m;
    static struct dbsnode held[MAXFEEDS];
    static CHAR from[UIDSIZ], toname[DBS_NAMSIZ], subject[DBS_SUBSIZ];
    INT nheld, sent, rc;

    memcpy(held,feeds,sizeof(held));    /* the tosser may be mid-message   */
    nheld=nfeeds;
    sent=nsent;
    memset(&m,0,sizeof(m));
    stzcpy(from,bm->from,UIDSIZ);
    {
        const CHAR *who=bm->to;
        INT n=strlen(prefix);

        if (bm->forum != EMLID && n > 0 && sameto(prefix,(CHAR *)who)
         && who[n] == ':') {            /* a reply to imported echo mail   */
            who+=n+1;
        }
        stzcpy(toname,who,DBS_NAMSIZ);
        if (bm->forum != EMLID && (!sameas((CHAR *)dbsOpt(17),"YES")
         || isvalfido(toname))) {       /* "Name@1:2/3" posts to Name      */
            CHAR *at=strchr(toname,'@');

            if (at != NULL) {
                *at='\0';
            }
        }
    }
    stzcpy(subject,bm->topic,DBS_SUBSIZ);
    m.fromname=from;
    m.toname=toname;
    m.subject=subject;
    m.text=text;
    m.origin=origin;
    m.tear=tearline;
    m.version=VERSION;
    m.serial=dbsSerial();
    stamp(&m.when);
    if (filatt == NULL || !(bm->flags&FILATT)) {
        filatt="";
    }
    if (bm->forum == EMLID && sameas((CHAR *)to,"HATCH")) {
        rc=GMEERR;
        if (*filatt != '\0') {
            if (dbsHatch(from,text,filatt,bm->attname) > 0) {
                rc=GMEOK;
            }
            unlink(filatt);
        }
    }
    else if (bm->forum == EMLID) {
        m.attr=ATTR_PRIVATE;
        if (bm->flags&PRIMSG) {
            m.attr|=ATTR_CRASH;
        }
        if (bm->flags&RECREQ) {
            m.attr|=ATTR_RECEIPT;
        }
        rc=exportnet(to,&m,filatt,bm->attname);
    }
    else {
        if (*toname == '\0' || sameas(toname,"** ALL **")) {
            strcpy(toname,"All");
        }
        if (*filatt != '\0') {
            writetolog(to,"Attachments are not sent with echomail");
            unlink(filatt);
        }
        rc=exportecho(to,&m);
    }
    memcpy(feeds,held,sizeof(held));
    nfeeds=nheld;
    nsent=sent;
    return(rc);
}

VOID
dbsLinkPassword(const struct dbsnode *adr,  /* the system */
                CHAR *pw)                   /* its password out (11 bytes) */
{
    struct pwdrec rec;
    struct dbsnode key=*adr;

    memset(&rec,0,sizeof(rec));
    dfaSetBlk(pwdbb);
    dfaAcqEQ(&rec,&key,0);
    dfaRstBlk();
    stzcpy(pw,rec.password,sizeof(rec.password)+1);
}

const CHAR *
dbsLogName(VOID)
{
    return(logname);
}

INT
dbsRescan(VOID)
{
    getwgareas(TRUE);
    return(nareas);
}

VOID
dbsListForums(FILE *f)                  /* echo areas carried as forums    */
{
    INT i;

    getwgareas(FALSE);
    fprintf(f,"\n%-32s %s\n","Echo area","Forum");
    for (i=0 ; i < nareas ; i++) {
        fprintf(f,"%-32s %s\n",areas[i].tag,areas[i].forum);
    }
    fprintf(f,"\nPass-through and downlinks:\n");
}

static VOID
init_exporter(VOID)
{
    stlcpy(dbsexp.prefix,prefix,PFXSIZ);
    stlcpy(dbsexp.name,dbsOpt(DBSNAM),EXPNSZ);
    stlcpy(dbsexp.desc,dbsOpt(DBSDSC),EXPDSZ);
    stlcpy(dbsexp.exmp,dbsOpt(DBSXMP),MAXADR);
    stlcpy(dbsexp.wrtkey,dbsOpt(DBSKEY),KEYSIZ);
    dbsexp.wrtchg=(SHORT)atoi(dbsOpt(DBSCHG));
    stlcpy(dbsexp.attkey,dbsOpt(DBSATKY),KEYSIZ);
    dbsexp.attchg=(SHORT)atoi(dbsOpt(DBSATCH));
    dbsexp.apkchg=(SHORT)atoi(dbsOpt(DBSPKCH));
    stlcpy(dbsexp.rrrkey,dbsOpt(DBSRRKY),KEYSIZ);
    dbsexp.rrrchg=(SHORT)atoi(dbsOpt(DBSRRCH));
    dbsexp.flags=EXPATT|EXPRRR|EXPPRI;
    dbsexp.helpmsg=dbshlp;
    dbsexp.valadr=valaddr;
    dbsexp.attspc=attdbs;
    dbsexp.sndmsg=snddbs;
    register_exp(&dbsexp);
}

VOID
dbsReload(VOID)                         /* the settings usable at once     */
{
    INT i;

    loglvl=atoi(dbsOpt(LOGLVL));
    loglvl2=atoi(dbsOpt(LOGLVL2));
    stzcpy(logname,dbsOpt(LOGFILE),sizeof(logname));
    pkt.wrapcol=atoi(dbsOpt(MAXMCOLS));
    maxdupes=atoi(dbsOpt(DUPENUMB));
    stzcpy(origin,dbsOpt(ORIGIN),sizeof(origin));
    stzcpy(tearline,dbsOpt(TEARLINE),sizeof(tearline));
    naka=nouradr=0;
    for (i=0 ; i < NZONES ; i++) {
        const CHAR *z=dbsOpt(ZONEN01+i);

        if (dbsParseAka(z,1,&aka[naka])) {
            ouradr[nouradr].zone=(USHORT)atoi(z);
            ouradr[nouradr].net=aka[naka].net;
            ouradr[nouradr].node=aka[naka].node;
            ouradr[nouradr++].point=0;
            naka++;
        }
    }
    for (i=0 ; i < NHIDDEN ; i++) {
        if (dbsParseAka(dbsOpt(HIDEAKA1+i),0,&aka[naka])) {
            naka++;
        }
    }
}

/* The allow database: which echo areas a downlink may ask for, and whom to
   ask for one we do not carry.  Once built by DBSALLOW.EXE; each ALLOWnn
   option is "file,uplink", the file giving one area tag per line.         */

/*
 * dbsAllowBuild - areas loaded, -1: left as it was
 */
INT
dbsAllowBuild(VOID)
{
    CHAR value[SETVSZ], line[200], *up, *p, *tag;
    static CHAR rec[ALLOWLEN];
    FILE *f;
    INT i, pass, n=0, lists=0;

    for (pass=0 ; pass < 2 ; pass++) {  /* first: are they all readable?   */
        for (i=0 ; i < NALLOW ; i++) {
            stzcpy(value,dbsOpt(ALLOW01+i),SETVSZ);
            if (*value == '\0' || sameas(value,"NONE")) {
                continue;
            }
            if ((up=strchr(value,',')) != NULL) {
                *up++='\0';
            }
            else {
                up="";
            }
            if ((f=fopen(value,FOPRA)) == NULL) {
                writetolog("Allow list not found",value);
                if (pass == 1) {
                    dfaRstBlk();
                }
                return(-1);
            }
            lists++;
            while (pass == 1 && fgets(line,sizeof(line),f) != NULL) {
                for (tag=line ; *tag == ' ' || *tag == '\t' ; tag++) {
                }
                for (p=tag ; (UCHAR)*p > ' ' ; p++) {
                }
                *p='\0';
                if (*tag == '\0' || *tag == ';') {
                    continue;
                }
                memset(rec,0,sizeof(rec));
                stzcpy(rec,tag,30);
                stzcpy(rec+ALLOWUPL,up,ALLOWLEN-ALLOWUPL);
                if (dfaInsertDup(rec)) {
                    n++;
                }
            }
            fclose(f);
        }
        if (lists == 0) {               /* none named: keep what is there  */
            if (pass == 1) {
                dfaRstBlk();
            }
            return(-1);
        }
        if (pass == 0) {
            dfaSetBlk(allowbb);
            while (dfaAcqLO(rec,0)) {
                dfaDelete();
            }
        }
    }
    dfaRstBlk();
    return(n);
}

/* A new install needs no setting up by hand: a data file that is not there
   yet is made from its .VIR, and the folders named in the settings are
   created, with any folders missing above them.
*/
#ifdef __MSDOS__
static GBOOL
copyvirgin(const CHAR *name)            /* the DOS engine has no dfaVirgin */
{
    CHAR from[32], to[16], buf[512];
    FILE *in, *out;
    GBOOL ok=TRUE;
    INT n;

    sprintf(from,"GCVIRDAT\\%s.VIR",name);      /* where the ZIP puts them  */
    sprintf(to,"%s.DAT",name);
    if ((in=fopen(from,FOPRB)) == NULL) {
        sprintf(from,"%s.VIR",name);            /* or beside the DLL        */
        if ((in=fopen(from,FOPRB)) == NULL) {
            return(FALSE);
        }
    }
    if ((out=fopen(to,FOPWB)) == NULL) {
        fclose(in);
        return(FALSE);
    }
    while (ok && (n=fread(buf,1,sizeof(buf),in)) > 0) {
        ok=(INT)fwrite(buf,1,n,out) == n;
    }
    fclose(in);
    ok=fclose(out) == 0 && ok;
    if (!ok) {
        unlink(to);
    }
    return(ok);
}
#else
#define copyvirgin(name) dfaVirgin(name,NULL)
#endif

static VOID
makedata(VOID)
{
    static const CHAR *names[]={
        "DBSSET","DBSMAILM","DBSALLOW","DBSPNODE","DBSPHONE",
        "DBSNODE","DBSAREAS","DBSDUPES","DBSROUTE"
    };
    CHAR dat[16];
    FILE *f;
    INT i;

    for (i=0 ; i < (INT)(sizeof(names)/sizeof(names[0])) ; i++) {
        sprintf(dat,"%s.DAT",names[i]);
        if ((f=fopen(dat,FOPRB)) != NULL) {
            fclose(f);
        }
        else if (copyvirgin(names[i])) {
            shocst("DBSMail data file made","%s",dat);
        }
    }
}

static VOID
makepath(const CHAR *path)              /* a folder and those above it     */
{
    CHAR part[DBS_PATHSIZ];
    CHAR *p;

    if (*path == '\0') {
        return;
    }
    stzcpy(part,path,sizeof(part));
    for (p=part+1 ; *p != '\0' ; p++) {
        if (*p == '\\' && p[-1] != ':') {
            *p='\0';
            mkdir(part);
            *p='\\';
        }
    }
    mkdir(part);
}

static VOID
makefolders(VOID)
{
    static const INT folders[]={INBND,OUTPKTS,OUTBND,MHSOUT,TSHCAN};
    CHAR path[DBS_PATHSIZ];
    CHAR *slash;
    INT i;

    for (i=0 ; i < (INT)(sizeof(folders)/sizeof(folders[0])) ; i++) {
        makepath(dbsOpt(folders[i]));
    }
    stzcpy(path,dbsOpt(LOGFILE),sizeof(path));
    if ((slash=strrchr(path,'\\')) != NULL) {
        *slash='\0';
        makepath(path);
    }
}

static VOID
readconfig(VOID)
{
    CHAR *slash;
    FILE *cf;

    dbsmb=opnmsg("dbsmail.mcv");
    rstmbk();
    makedata();
    dbsSetInit();
    stzcpy(prefix,dbsOpt(DBSPFX),sizeof(prefix));
    {
        static CHAR in[SETVSZ], out[SETVSZ], bnd[SETVSZ];

        stzcpy(in,dbsOpt(INBND),SETVSZ);
        stzcpy(out,dbsOpt(OUTPKTS),SETVSZ);
        stzcpy(bnd,dbsOpt(OUTBND),SETVSZ);
        inbound=in;
        outpkts=out;
        outbound=bnd;
    }
    dbsReload();
    makefolders();
    setmbk(dbsmb);
    fixtext.header=stgopt(DFHEADER);
    fixtext.added=stgopt(DFDETAIA);
    fixtext.already=stgopt(DFDETAIC);
    fixtext.removed=stgopt(DFDETAIR);
    fixtext.notconnected=stgopt(DFDETAIO);
    fixtext.nonexistent=stgopt(DFDETAIN);
    fixtext.forwarded=stgopt(DFDETAIF);
    fixtext.trailer=stgopt(DFTAILER);
    fixtext.badpass=stgopt(DFBADPSS);
    fixtext.help=stgopt(HELPAFIX);
    rstmbk();

    /* the bad-packet folder sits beside the inbound folder */
    stzcpy(baddir,inbound,DBS_PATHSIZ-20);
    if ((slash=strrchr(baddir,'\\')) != NULL) {
        slash[1]='\0';
    }
    else {
        baddir[0]='\0';
    }
    strcat(baddir,"BADPKT");
    mkdir(baddir);
    strcat(baddir,"\\");
    sprintf(passdir,"%.100s\\PASSTHRU",outpkts);
    mkdir(passdir);
    strcat(passdir,"\\");

    if ((cf=fopen("DBSDUPES.DA2",FOPRB)) != NULL) {
        fread(&dupseq,sizeof(dupseq),1,cf);
        fclose(cf);
    }
}

VOID EXPORT
init__dbsmail(VOID)
{
    memset(&pkt,0,sizeof(pkt));
    readconfig();
    areabuf=(struct areabuf *)alczer(MAXAREAS*sizeof(struct areabuf));
    areas=(struct dbsarea *)alczer(MAXAREAS*sizeof(struct dbsarea));
    msg=(struct dbsmsg *)alczer(sizeof(struct dbsmsg));
    imp=(struct dbsimport *)alczer(sizeof(struct dbsimport));
    gmsg=(struct message *)alczer(sizeof(struct message));
    gmework=alczer(GMEWRKSZ);
    pkt.rawtext=(CHAR *)alczer(DBS_RAWSIZ);
    fwdin=(CHAR *)alczer(FWDMAX);
    fwdout=(CHAR *)alczer(FWDMAX);
    fwdbody=(CHAR *)alczer(FWDMAX);
    aliasbb=dfaOpen("DBSMAILM.DAT",ALIASLEN,NULL);
    fixreply=(CHAR *)alczer(DBS_FIXREPLY);
    zip=(struct dbszip *)alczer(sizeof(struct dbszip));
    allowbb=dfaOpen("DBSALLOW.DAT",ALLOWLEN,NULL);
    pwdbb=dfaOpen("DBSPNODE.DAT",PWDLEN,NULL);
    feedbb=dfaOpen("DBSAREAS.DAT",FEEDLEN,NULL);
    dupbb=dfaOpen("DBSDUPES.DAT",sizeof(struct duperec),NULL);
    routebb=dfaOpen("DBSROUTE.DAT",ROUTELEN,NULL);
    dbsAllowBuild();
    mkdir(outbound);
    init_exporter();
    dbsLineInit();
    dbsCallInit();
    dbsNodeInit();
    dbsPollInit();
    dbsKeepInit();
    dbsFileInit();
    dbsTicInit();
    ini_editor();
    shocst("DBSMail " VERSION,"DachshBoard Software, FidoNet tosser, exporter and mailer");
    rtkick(10,dbsmail_main);
}
