/****************************************************************************
 *                                                                          *
 *   DBSMail - FidoNet mailer / tosser for Worldgroup               v2.10d  *
 *                                                                          *
 *   DBSTOSS.C - packets, tossing, forwarding, duplicates, MHS              *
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
#include <stdlib.h>
#include <ctype.h>
#include "DBSTOSS.H"
#include "DBSCRT.H"

/*--- FTS-0001 packet reading ---------------------------------------------*/

/* Behaviour follows DBSMail 2.10c.  The caller closes and disposes of the
   packet file according to the return value.
*/

#define SOH      0x01                   /* starts a kludge line            */
#define LF       0x0A
#define CR       0x0D
#define SOFTCR   0x8D

VOID
v3pkttov2pkt(const struct dbsaddr *adr,  /* address to convert */
             struct pktmsghdr *hdr)      /* packet header to fill in */
{
    hdr->type=2;
    hdr->orignode=adr->orignode;
    hdr->destnode=adr->destnode;
    hdr->orignet=adr->orignet;
    hdr->destnet=adr->destnet;
    hdr->attr=adr->attr;
    hdr->cost=0;
}


/*
 * readfield - read a NUL terminated field
 */
static INT
readfield(FILE *fp, CHAR *dst, INT size)
{
    INT i;

    for (i=0 ; i < size ; i++) {
        if (fread(&dst[i],1,1,fp) != 1 || dst[i] == '\0') {
            return(1);                  /* a short file ends the field too */
        }
    }
    dst[size-1]='\0';
    return(0);
}


/*
 * readtext - read, filter and wrap the body
 */
static INT
readtext(FILE *fp, struct dbspktin *pkt, CHAR *text)
{
    INT i=0;
    INT linelen=0;
    INT visible=1;                      /* 0 while inside a kludge line    */
    INT more=1;
    CHAR c=0;
    UCHAR u;

    while (more && i < DBS_TXTBUF-DBS_TXTSLACK) {
        if (fread(&c,1,1,fp) != 1) {
            more=0;                     /* a short file ends the message   */
            break;
        }
        u=(UCHAR)c;
        if (pkt->rawlen < DBS_RAWSIZ-1) {
            pkt->rawtext[pkt->rawlen++]=c;
            pkt->rawtext[pkt->rawlen]='\0';
        }
        text[i]=c;
        if (u == CR || u == LF) {
            linelen=0;
        }
        else {
            linelen++;
        }
        if (linelen > pkt->wrapcol && u == ' ') {
            text[i++]=LF;
            linelen=0;
            continue;
        }
        if (u == SOH) {
            visible=0;
        }
        if (visible && (u == SOFTCR || u == LF)) {
            continue;                   /* dropped                         */
        }
        if (u == '\0') {
            more=0;
        }
        if (u == CR) {
            text[i]=LF;
            if (!visible) {
                visible=1;              /* the kludge line's own CR goes   */
                continue;
            }
        }
        if (visible) {
            i++;
        }
    }
    if (more && i >= DBS_TXTBUF-DBS_TXTSLACK) {
        /* oversized message: skip the rest of it (new in 2.10c) */
        while (fread(&c,1,1,fp) == 1) {
            if (c == '\0') {
                more=0;
                break;
            }
        }
    }
    if (more) {                         /* file ended inside the message   */
        if (i > 0) {
            text[i-1]='\0';
        }
        return(0);
    }
    return(1);
}

INT
readnextmessage(FILE *fp,               /* open packet file */
                struct dbspktin *pkt,   /* raw text and state of this message */
                struct pktmsghdr *hdr,  /* packed message header read from it */
                struct dbsmsg *msg)     /* message built from it */
{
    WIRE16 type=0;
    INT ok;

    pkt->rawlen=0;
    pkt->truncated=0;
    pkt->rawtext[0]='\0';
    memset(msg,0,sizeof(struct dbsmsg));
    memset(hdr,0,sizeof(struct pktmsghdr));

    if (fread(&type,2,1,fp) != 1 || type != 2) {
        pkt->truncated=feof(fp) != 0;
        return(DBSRD_END);
    }
    if (fread(&hdr->orignode,12,1,fp) != 1) {
        return(DBSRD_BAD);
    }
    sprintf(pkt->origadr,"%d:%d/%d.%d",(SHORT)pkt->origzone,
          (SHORT)hdr->orignet,(SHORT)hdr->orignode,(SHORT)pkt->origpoint);
    sprintf(pkt->destadr,"%d:%d/%d.%d",(SHORT)pkt->destzone,
          (SHORT)hdr->destnet,(SHORT)hdr->destnode,(SHORT)pkt->destpoint);

    if (!readfield(fp,msg->date,DBS_DATESIZ)) {
        return(DBSRD_BAD);
    }
    ok=readfield(fp,msg->to,DBS_NAMESIZ);
    ok=ok && readfield(fp,msg->from,DBS_NAMESIZ);
    ok=ok && readfield(fp,msg->subj,DBS_SUBJSIZ);
    ok=ok && readtext(fp,pkt,msg->text);
    pkt->truncated=feof(fp) != 0;
    return(ok ? DBSRD_MESSAGE : DBSRD_BAD);
}

/*--- pass-through: packet names, SEEN-BY / PATH, outbound packets --------*/

/* Packet names are those of earlier versions.  SEEN-BY and PATH follow
   FTS-0004.  Outbound packets always end with the two zero bytes.
*/

#define PKTHDR    58
#define PKTPW      8                   /* password field at offset 26  */
#define LINEMAX   76

static CHAR
namechar(                               /* digit of a packet file name     */
INT v)                                  /*   0-99                          */
{
    if (v < 10) {
        return((CHAR)('0'+v));
    }
    if (v < 36) {
        return((CHAR)('A'+v-10));
    }
    return((CHAR)(0xAF+v-36));
}

VOID
mailname2(                              /* mailname2: 8.3 from an address  */
const struct dbsnode *a,
CHAR *name)
{
    UINT zone=a->zone%10000;

    dbsprintf(name,13,"%c%c%c%c%c%c%c%c.%c%c%c",
          namechar(zone/100),namechar(zone%100),
          namechar(a->net/10000),namechar(a->net/100%100),
          namechar(a->net%100),namechar(a->node/10000),
          namechar(a->node/100%100),namechar(a->node%100),
          namechar(a->point/10000),namechar(a->point/100%100),
          namechar(a->point%100));
}

static INT
namevalue(CHAR ch)                      /* the other way round             */
{
    INT c=(UCHAR)ch;

    if (c >= '0' && c <= '9') {
        return(c-'0');
    }
    if (c >= 'A' && c <= 'Z') {
        return(c-'A'+10);
    }
    return(c >= 0xAF && c <= 0xEE ? c-0xAF+36 : -1);
}

INT
filetoaddress(const CHAR *name,struct dbsnode *a)
{
    INT v[11], i, j;

    if (strlen(name) != 12 || name[8] != '.') {
        return(0);
    }
    for (i=0,j=0 ; i < 12 ; i++) {
        if (i != 8 && (v[j++]=namevalue(name[i])) < 0) {
            return(0);
        }
    }
    a->zone=(USHORT)(v[0]*100+v[1]);
    a->net=(USHORT)(v[2]*10000+v[3]*100+v[4]);
    a->node=(USHORT)(v[5]*10000+v[6]*100+v[7]);
    a->point=(USHORT)(v[8]*10000+v[9]*100+v[10]);
    return(1);
}

static const CHAR *
nextline(const CHAR *p)
{
    while (*p != '\0' && *p != '\r') {
        p++;
    }
    while (*p == '\r' || *p == '\n') {
        p++;
    }
    return(p);
}

static INT
isseen(const CHAR *p)
{
    return(strncmp(p,"SEEN-BY:",8) == 0);
}

static INT
ispath(const CHAR *p)
{
    return(strncmp(p,"\001PATH:",6) == 0);
}

static INT
rest(const CHAR *p)                     /* wrapped digits, or blank        */
{
    while (*p == ' ' || *p == '/' || *p == '\n' || (*p >= '0' && *p <= '9')) {
        p++;
    }
    return(*p == '\r' || *p == '\0');
}

static const CHAR *                     /* start of the trailing block     */
trailer(const CHAR *body)
{
    const CHAR *p, *q;

    for (p=body ; *p != '\0' ; p=nextline(p)) {
        if (!isseen(p) && !ispath(p)) {
            continue;
        }
        for (q=p ; *q != '\0' ; q=nextline(q)) {
            if (!isseen(q) && *q != '\001' && !rest(q)) {
                break;
            }
        }
        if (*q == '\0') {
            return(p);
        }
    }
    return(p);
}

static VOID
addaddr(                                /* add to a list, no duplicates    */
struct dbsnode *list,
INT *n,
UINT net,
UINT node)
{
    INT i;

    for (i=0 ; i < *n ; i++) {
        if (list[i].net == net && list[i].node == node) {
            return;
        }
    }
    if (*n < DBS_MAXSEEN) {
        list[*n].zone=list[*n].point=0;
        list[*n].net=(USHORT)net;
        list[*n].node=(USHORT)node;
        (*n)++;
    }
}

static VOID
readseenby(                             /* "net/node node ..." of one line */
const CHAR *p,
UINT *net,
struct dbsnode *list,
INT *n,
INT dedupe)
{
    UINT v;
    const CHAR *end;

    while (*p != '\0' && *p != '\r') {
        if (*p < '0' || *p > '9') {
            p++;
            continue;
        }
        for (v=0, end=p ; *end >= '0' && *end <= '9' ; end++) {
            v=v*10+(*end-'0');
        }
        if (*end == '/') {
            *net=v;
            p=end+1;
            continue;
        }
        if (dedupe) {
            addaddr(list,n,*net,v);
        }
        else if (*n < DBS_MAXSEEN) {
            list[*n].zone=list[*n].point=0;
            list[*n].net=(USHORT)*net;
            list[*n].node=(USHORT)v;
            (*n)++;
        }
        p=end;
    }
}

static VOID
collect(                                /* the trailer's SEEN-BY or PATH   */
const CHAR *p,
INT path,
struct dbsnode *list,
INT *n)
{
    UINT net=0;
    INT in=0;

    for ( ; *p != '\0' ; p=nextline(p)) {
        if (isseen(p) || ispath(p)) {
            in=path ? ispath(p) : isseen(p);
            if (in) {
                readseenby(p+(path ? 6 : 8),&net,list,n,!path);
            }
        }
        else if (*p == '\001') {
            in=0;
        }
        else if (in) {
            readseenby(p,&net,list,n,!path);
        }
    }
}

static struct dbsnode seen[DBS_MAXSEEN];

INT
sbexist(const CHAR *body,  /* message body */
        INT net,           /* net to look for */
        INT node)          /* node to look for */
{
    INT i, n=0;

    collect(trailer(body),0,seen,&n);
    for (i=0 ; i < n ; i++) {
        if (seen[i].net == (USHORT)net
         && seen[i].node == (USHORT)node) {
            return(1);
        }
    }
    return(0);
}

static VOID
sortnodes(                              /* by net, then node               */
struct dbsnode *list,
INT n)
{
    struct dbsnode t;
    INT i, j;

    for (i=1 ; i < n ; i++) {
        t=list[i];
        for (j=i ; j > 0 && (list[j-1].net > t.net
            || (list[j-1].net == t.net && list[j-1].node > t.node)) ; j--) {
            list[j]=list[j-1];
        }
        list[j]=t;
    }
}

static INT
put(CHAR *out,      /* output buffer */
    LONG size,      /* buffer size */
    LONG *len,      /* bytes used so far */
    const CHAR *s,  /* text to add */
    LONG n)         /* its length */
{
    if (*len+n >= size) {
        return(0);
    }
    memcpy(out+(UINT)*len,s,(UINT)n);
    *len+=n;
    out[(UINT)*len]='\0';
    return(1);
}

static INT
putnodes(                               /* write wrapped list lines        */
CHAR *out,
LONG size,
LONG *len,
const CHAR *tag,
const struct dbsnode *list,
INT n)
{
    CHAR line[LINEMAX+24];
    CHAR item[16];
    INT i, ok=1;
    LONG net=-1;

    line[0]='\0';
    for (i=0 ; i < n ; i++) {
        if (line[0] != '\0' && strlen(line) > LINEMAX-12) {
            strcat(line,"\r");
            ok=ok && put(out,size,len,line,(LONG)strlen(line));
            line[0]='\0';
        }
        if (line[0] == '\0') {
            strcpy(line,tag);
            net=-1;
        }
        if (net == (LONG)list[i].net) {
            sprintf(item," %u",(UINT)list[i].node);
        }
        else {
            sprintf(item," %u/%u",(UINT)list[i].net,
                  (UINT)list[i].node);
            net=list[i].net;
        }
        strcat(line,item);
    }
    if (line[0] != '\0') {
        strcat(line,"\r");
        ok=ok && put(out,size,len,line,(LONG)strlen(line));
    }
    return(ok);
}


/*
 * dbsSeenByUpdate - new length, -1 = does not fit
 */
LONG
dbsSeenByUpdate(const CHAR *body,       /* as it was in the packet */
                const struct dbsnode *add, /* nodes now also seeing it */
                INT nadd,
                const struct dbsnode *us, /* goes at the end of PATH */
                CHAR *out,
                LONG outsize)
{
    static struct dbsnode path[DBS_MAXSEEN];
    const CHAR *cut=trailer(body);
    const CHAR *p;
    LONG len=0;
    INT i, n=0, npath=0, ok;

    out[0]='\0';
    ok=put(out,outsize,&len,body,(LONG)(cut-body));
    if (len > 0 && out[(UINT)len-1] != '\r' && out[(UINT)len-1] != '\n') {
        ok=ok && put(out,outsize,&len,"\r",1);
    }
    collect(cut,0,seen,&n);
    for (i=0 ; i < nadd ; i++) {
        if (add[i].point == 0) {        /* points are never listed         */
            addaddr(seen,&n,add[i].net,add[i].node);
        }
    }
    sortnodes(seen,n);
    ok=ok && putnodes(out,outsize,&len,"SEEN-BY:",seen,n);

    collect(cut,1,path,&npath);
    if (us->point == 0 && npath < DBS_MAXSEEN
     && (npath == 0 || path[npath-1].net != us->net
      || path[npath-1].node != us->node)) {
        path[npath++]=*us;
    }
    ok=ok && putnodes(out,outsize,&len,"\001PATH:",path,npath);

    for (p=cut ; *p != '\0' ; p=nextline(p)) { /* other kludge lines      */
        if (*p == '\001' && !ispath(p)) {
            ok=ok && put(out,outsize,&len,p,(LONG)(nextline(p)-p));
        }
    }
    return(ok ? len : -1L);
}

static VOID
word(UCHAR *p,UINT v)
{
    p[0]=(UCHAR)v;
    p[1]=(UCHAR)(v>>8);
}

static INT
password(FILE *fp,const CHAR *pw)       /* into the header at fp */
{
    CHAR field[PKTPW];

    dbsncpy(field,pw,PKTPW);
    return(fwrite(field,1,PKTPW,fp) == PKTPW);
}


/*
 * dbsAppendPacket - add a packed message to a packet
 */
INT
dbsAppendPacket(const CHAR *path,
                const struct dbsnode *from,
                const struct dbsnode *to,
                const struct dbsstamp *when,
                const CHAR *pw,         /* packet password, or "" */
                const CHAR *msg,        /* header, strings, text and NUL */
                UINT len)
{
    UCHAR h[PKTHDR];
    FILE *fp;
    INT ok;

    if ((fp=fopen(path,"r+b")) != NULL) {
        ok=1;                           /* a waiting packet gets it too  */
        if (pw[0] != '\0') {
            ok=fseek(fp,26L,SEEK_SET) == 0 && password(fp,pw);
        }
        ok=ok && fseek(fp,-2L,SEEK_END) == 0;
    }
    else {
        if ((fp=fopen(path,"wb")) == NULL) {
            return(0);
        }
        memset(h,0,sizeof(h));
        word(h,from->node);
        word(h+2,to->node);
        word(h+4,when->year);
        word(h+6,when->month-1);
        word(h+8,when->day);
        word(h+10,when->hour);
        word(h+12,when->minute);
        word(h+14,when->second);
        word(h+16,1);
        word(h+18,2);
        word(h+20,from->net);
        word(h+22,to->net);
        dbsncpy((char *)h+26,pw,PKTPW);
        word(h+34,from->zone);
        word(h+36,to->zone);
        h[41]=1;                        /* capability word, type 2+        */
        word(h+44,1);
        word(h+46,from->zone);
        word(h+48,to->zone);
        word(h+50,from->point);
        word(h+52,to->point);
        ok=fwrite(h,1,PKTHDR,fp) == PKTHDR;
    }
    ok=ok && fwrite(msg,1,len,fp) == len && fwrite("\0\0",1,2,fp) == 2;
    return((fclose(fp) == 0) && ok);
}

/*--- message identity (from read_next_msg, 2.10c) ------------------------*/

/* 2.10d: a long MSGID no longer loses its serial number when it is cut
   to the size of the DBSDUPES key.
*/

#define IDKEEP   25                     /* start of a long ID that is kept */


/*
 * dbscrc16 - CRC-16/XMODEM (calculatecrc)
 */
USHORT
dbscrc16(const VOID *p, UINT n)
{
    const UCHAR *b=p;
    USHORT crc=0;
    INT i;

    while (n--) {
        crc^=(USHORT)(*b++ << 8);
        for (i=0 ; i < 8 ; i++) {
            crc=(USHORT)((crc&0x8000) ? (crc << 1)^0x1021 : crc << 1);
        }
    }
    return(crc);
}

VOID
removeatcrlf(CHAR *s)
{
    size_t n=0;

    while (s[n] != '\0' && s[n] != '\r' && s[n] != '\n') {
        n++;
    }
    while (n > 0 && s[n-1] == ' ') {
        n--;
    }
    s[n]='\0';
}

static INT
after(                                  /* number following a separator    */
const CHAR *s,
CHAR sep)
{
    const CHAR *p=strchr(s,sep);

    return((p != NULL && isdigit((UCHAR)p[1])) ? (INT)atol(p+1) : 0);
}

VOID
formataddress(CHAR *s)                  /* DBS_IDSIZ bytes */
{
    INT zone=(INT)atol(s);
    INT node=after(s,'/');
    INT net=after(s,':');
    INT point=after(s,'.');

    dbsprintf(s,30,"%d:%d/%d.%d",(SHORT)zone,(SHORT)net,(SHORT)node,(SHORT)point);
}

VOID
dbsMessageId(const CHAR *rawtext,       /* body as it was in the packet */
             const struct dbsmsg *msg,
             struct dbsmsgid *id)
{
    const CHAR *p=strstr(rawtext,"MSGID: ");
    CHAR full[100];
    CHAR *space;
    size_t n;

    if (p == NULL) {                    /* no MSGID: checksum plus date    */
        sprintf(id->key,"%04x%.19s",
              dbscrc16(msg,0xAD),msg->date);
        removeatcrlf(id->key);
        strcpy(id->sender,"NOT-ON-FILE");
        return;
    }
    dbsncpy(full,p+7,sizeof(full)-1);
    full[sizeof(full)-1]='\0';
    removeatcrlf(full);
    n=strlen(full);
    if (n < DBS_IDSIZ) {
        strcpy(id->key,full);           /* same key as earlier versions    */
    }
    else {
        sprintf(id->key,"%.*s~%04x%04x",IDKEEP-1,full,
              dbscrc16(full,(UINT)n),dbscrc16(full+IDKEEP-1,(UINT)n-IDKEEP+1));
    }
    dbsncpy(id->sender,full,DBS_IDSIZ-1);
    id->sender[DBS_IDSIZ-1]='\0';
    if ((space=strchr(id->sender,' ')) != NULL) {
        *space='\0';
    }
    formataddress(id->sender);
}

/* 2.10d: netmail without a MSGID still says where it came from: in the
   INTL and FMPT lines, or in the message header.
*/
VOID
dbsNetmailSender(
const CHAR *rawtext,                    /* body as it was in the packet */
const struct pktmsghdr *hdr,            /* packed message header        */
INT zone,                               /* if there is no INTL line     */
CHAR *out)                              /* DBS_IDSIZ bytes              */
{
    const CHAR *p;
    UINT dz, dn, dd, oz, on, od, z=(UINT)zone, net=hdr->orignet;
    UINT node=hdr->orignode, point=0;

    if ((p=strstr(rawtext,"\001INTL ")) != NULL
     && sscanf(p+6,"%u:%u/%u %u:%u/%u",&dz,&dn,&dd,&oz,&on,&od) == 6) {
        z=oz;
        net=on;
        node=od;
    }
    if ((p=strstr(rawtext,"\001FMPT ")) != NULL) {
        point=(UINT)atoi(p+6);
    }
    dbsprintf(out,48,"%u:%u/%u.%u",z,net,node,point);
}

INT
ouraddress(                             /* net and node only, no zone      */
const struct dbsaka *aka,
INT n,
INT net,
INT node)
{
    INT i;

    for (i=0 ; i < n && i < DBS_MAXAKA ; i++) {
        if (aka[i].net == net && aka[i].node == node) {
            return(1);
        }
    }
    return(0);
}

/*--- message preparation for tossing (from tossmessage, 2.10c) -----------*/

/* No host calls here: the caller does the alias lookup, getfid(), the
   on-line notification and impmsg().
*/

static VOID
copyz(                                  /* like stzcpy()                   */
CHAR *dst,
const CHAR *src,
INT size)
{
    dbsncpy(dst,src,size-1);
    dst[size-1]='\0';
}

static INT
samen(                                  /* case-blind strncmp equality     */
const CHAR *a,
const CHAR *b,
INT n)
{
    for ( ; n > 0 ; n--, a++, b++) {
        if (toupper((UCHAR)*a) != toupper((UCHAR)*b)) {
            return(0);
        }
        if (*a == '\0') {
            break;
        }
    }
    return(1);
}


/*
 * seenline - part of a trailing SEEN-BY block?
 */
static INT
seenline(const CHAR *p)
{
    if (strncmp(p,"SEEN-BY:",8) == 0) {
        return(1);
    }
    /* blank, or the wrapped rest of a long SEEN-BY line */
    while (*p == ' ' || *p == '/' || (*p >= '0' && *p <= '9')) {
        p++;
    }
    return(*p == '\n' || *p == '\0');
}

VOID
fixmsgtext(                             /* cut the SEEN-BY lines at the end*/
CHAR *text)
{
    CHAR *p, *q;

    for (p=text ; p != NULL ; p=strchr(p,'\n'), p=(p == NULL) ? NULL : p+1) {
        if (p == text || strncmp(p,"SEEN-BY:",8) != 0) {
            continue;
        }
        for (q=p ; q != NULL && seenline(q) ; ) {
            if ((q=strchr(q,'\n')) != NULL) {
                q++;
            }
        }
        if (q == NULL) {                /* nothing but SEEN-BY follows     */
            *p='\0';
            return;
        }
    }
}

INT
dbsIsArchive(                           /* mail bundle or TIC file name?   */
const CHAR *name)
{
    static const CHAR *upper[]={".TIC",".tic",".Tic",".SU",".MO",".TU",
                          ".WE",".TH",".FR",".SA"};
    static const CHAR *days[]={"SU","MO","TU","WE","TH","FR","SA"};
    const CHAR *dot;
    INT i;

    for (i=0 ; i < 10 ; i++) {
        if (strstr(name,upper[i]) != NULL) {
            return(1);
        }
    }
    if ((dot=strchr(name,'.')) != NULL) {
        for (i=0 ; i < 7 ; i++) {
            if (samen(dot+1,days[i],2)) {
                return(1);
            }
        }
    }
    return(0);
}


/*
 * findforum - convertareaname
 */
static INT
findforum(const struct dbstossctx *ctx,  /* toss context */
          CHAR *area)                    /* echo area name */
{
    INT i;

    if (strlen(area) <= 1) {
        return(0);
    }
    for (i=0 ; i < ctx->nareas ; i++) {
        if (samen(ctx->areas[i].tag,area,DBS_AREASIZ)) {
            copyz(area,ctx->areas[i].forum,DBS_AREASIZ);
            return(1);
        }
    }
    return(0);
}

static VOID
attachment(const struct dbsmsg *msg,      /* message */
           const struct dbstossctx *ctx,  /* toss context */
           struct dbsimport *imp)         /* import record to fill in */
{
    CHAR first[100];
    const CHAR *name, *p;
    static const CHAR stops[]=",; ";
    CHAR *cut;
    INT i;

    copyz(first,msg->subj,sizeof(first));
    for (i=0 ; i < 3 ; i++) {
        if ((cut=strchr(first,stops[i])) != NULL) {
            *cut='\0';
        }
    }
    name=first;
    for (p=first ; *p != '\0' ; p++) {
        if (*p == '\\' || *p == '/' || *p == ':') {
            name=p+1;
        }
    }
    /* 2.10d: only a plain file name in the inbound folder.  The original
        used the subject as written, so a sender could name any file.     */
    if (*name == '\0' || *name == '.' || strlen(name) >= DBS_ATTSIZ) {
        return;
    }
    copyz(imp->attname,name,DBS_ATTSIZ);
    imp->flags=DBS_ATTFLAGS;
    sprintf(imp->filatt,"%.100s\\%s",ctx->inbound,imp->attname);
}


/*
 * dbsPrepareImport - 0 = unknown area, not imported
 */
INT
dbsPrepareImport(struct dbsmsg *msg,            /* message */
                 const struct pktmsghdr *hdr,   /* packet header */
                 const struct dbstossctx *ctx,  /* toss context */
                 struct dbsimport *imp)         /* import record to fill in */
{
    CHAR *p;
    INT i;

    memset(imp,0,sizeof(struct dbsimport));
    fixmsgtext(msg->text);

    if (samen(msg->text,"AREA:",5) && (hdr->attr&ATTR_PRIVATE)) {
        msg->text[4]='>';               /* private echomail goes as netmail*/
    }
    imp->echo=samen(msg->text,"AREA:",5);
    if (!imp->echo) {
        copyz(imp->area,msg->to,DBS_AREASIZ);
    }
    else {
        copyz(imp->area,msg->text+5,DBS_AREASIZ);
        for (i=1 ; i < DBS_AREASIZ ; i++) {
            if ((UCHAR)imp->area[i] < 0x21) {
                imp->area[i]='\0';
                break;
            }
        }
        if (!findforum(ctx,imp->area)) {
            return(0);
        }
    }
    sprintf(imp->from,"%.10s:%.36s@%.30s",ctx->prefix,msg->from,ctx->origadr);
    copyz(imp->to,msg->to,DBS_TOSIZ);
    copyz(imp->topic,msg->subj,DBS_TOPICSIZ);
    if (!dbsIsArchive(msg->subj) && (hdr->attr&ATTR_FILE)) {
        attachment(msg,ctx,imp);
    }

    p=msg->text;
    if (imp->echo) {                    /* drop the AREA: line             */
        while (*p != '\r' && *p != '\0' && *p != '\n') {
            p++;
        }
        while (*p == '\r' || *p == '\n') {
            p++;
        }
    }
    p--;                                /* body always starts with a CR    */
    *p='\r';
    imp->text=p;
    return(1);
}

/*--- keep damaged packets, and recover what can be read from them --------*/

static const CHAR *months="JanFebMarAprMayJunJulAugSepOctNovDec";

static INT
ismonth(const CHAR *s)
{
    INT i;

    for (i=0 ; i < 36 ; i+=3) {
        if (memcmp(s,months+i,3) == 0) {
            return(1);
        }
    }
    return(0);
}


/*
 * msgstart - a packed message starts here?
 */
static INT
msgstart(const UCHAR *p)                /* DBS_PEEK bytes */
{
    const CHAR *d=(const CHAR *)p+14;

    if (p[0] != 2 || p[1] != 0 || d[19] != '\0' || d[16] != ':') {
        return(0);
    }
    if (d[2] == ' ' && d[6] == ' ' && d[13] == ':') {
        return(ismonth(d+3));           /* "01 Jan 86  02:34:56"           */
    }
    return(d[3] == ' ' && d[13] == ' ' && ismonth(d+7)); /* SEAdog form   */
}

INT
dbsResync(                              /* find the next message at/after  */
FILE *fp,                               /*   "from" and seek to it         */
LONG from)
{
    UCHAR win[DBS_PEEK];
    INT c;

    if (fseek(fp,from,SEEK_SET) != 0
     || fread(win,1,DBS_PEEK,fp) != DBS_PEEK) {
        return(0);
    }
    for (;;) {
        if (msgstart(win)) {
            return(fseek(fp,from,SEEK_SET) == 0);
        }
        if ((c=getc(fp)) == EOF) {
            return(0);
        }
        memmove(win,win+1,DBS_PEEK-1);
        win[DBS_PEEK-1]=(UCHAR)c;
        from++;
    }
}

INT
dbsQuarantine(                          /* move a packet into baddir       */
const CHAR *path,
const CHAR *baddir,                     /* ends in a path separator        */
CHAR *newpath)                          /* DBS_PATHSIZ bytes               */
{
    const CHAR *name=path;
    const CHAR *p;
    CHAR *dot;
    FILE *fp;
    INT n;

    for (p=path ; *p != '\0' ; p++) {
        if (*p == '\\' || *p == '/' || *p == ':') {
            name=p+1;
        }
    }
    if (strlen(baddir)+strlen(name)+5 >= DBS_PATHSIZ) {
        return(0);
    }
    DBSSTRCPY(newpath,strlen(baddir)+1,baddir);
    DBSSTRCAT(newpath,strlen(baddir)+strlen(name)+1,name);
    for (n=0 ; n < 100 ; n++) {
        if ((fp=fopen(newpath,"rb")) == NULL) {
            return(rename(path,newpath) == 0);
        }
        fclose(fp);                     /* never overwrite an earlier one  */
        dot=strrchr(newpath+strlen(baddir),'.');
        if (dot == NULL) {
            dot=newpath+strlen(newpath);
        }
        dbsprintf(dot,12,".B%02d",n);
    }
    return(0);
}

INT
dbsKeepMessage(                         /* save one message for re-tossing */
FILE *src,                              /*   the packet being tossed       */
LONG start,                             /*   where the message starts      */
LONG end,                               /*   and where it ends             */
const CHAR *keep)                       /*   packet that collects them     */
{
    CHAR buf[512];
    LONG here=ftell(src);
    LONG left;
    size_t n;
    FILE *fp;
    INT ok=0;

    if ((fp=fopen(keep,"r+b")) != NULL) {
        ok=fseek(fp,-2L,SEEK_END) == 0; /* over the end marker   */
    }
    else if ((fp=fopen(keep,"wb")) != NULL) { /* copy the packet header*/
        ok=fseek(src,0L,SEEK_SET) == 0
          && fread(buf,1,DBS_PKTHDR,src) == DBS_PKTHDR
          && fwrite(buf,1,DBS_PKTHDR,fp) == DBS_PKTHDR;
    }
    if (fp != NULL) {
        ok=ok && fseek(src,start,SEEK_SET) == 0;
        for (left=end-start ; ok && left > 0 ; left-=(LONG)n) {
            n=left > (LONG)sizeof(buf) ? sizeof(buf) : (size_t)left;
            ok=fread(buf,1,n,src) == n && fwrite(buf,1,n,fp) == n;
        }
        ok=ok && fwrite("\0\0",1,2,fp) == 2;
        ok=(fclose(fp) == 0) && ok;
    }
    fseek(src,here,SEEK_SET);
    return(ok);
}

/*--- the headers of an MHS (SMF-70) message file -------------------------*/

/* DBSMail - FidoNet mailer / tosser for Worldgroup
   (C) Copyright DachshBoard Software
   DBSMHS.C - the headers of an MHS (SMF-70) message file
*/

static UINT                             /* characters before any of "stop" */
upto(const CHAR *s,const CHAR *stop)
{
    UINT n=0;

    while (s[n] != '\0' && strchr(stop,s[n]) == NULL) {
        n++;
    }
    return(n);
}

static const CHAR *                     /* the value, if the line is that  */
value(const CHAR *line,  /* control line */
      const CHAR *name)  /* keyword to find */
{
    while (*name != '\0') {
        if (tolower((UCHAR)*line++) != tolower((UCHAR)*name++)) {
            return(NULL);
        }
    }
    while (*line == ' ' || *line == '\t') {
        line++;
    }
    return(line);
}

static VOID                             /* up to "stop", without blanks    */
take(CHAR *to,          /* destination */
     UINT size,         /* destination size */
     const CHAR *s,     /* source */
     const CHAR *stop)  /* stop at this text */
{
    UINT len=upto(s,stop);

    while (len > 0 && s[len-1] == ' ') {
        len--;
    }
    if (len >= size) {
        len=size-1;
    }
    memcpy(to,s,len);
    to[len]='\0';
}

static VOID                             /* a plain file name, no folders   */
plain(CHAR *to,const CHAR *s)
{
    take(to,13,s,"\r\n");
    if (upto(to,"\\/: ") != strlen(to) || to[0] == '.' || strlen(s) == 0
     || upto(s,"\r\n") > 12) {
        to[0]='\0';
    }
}

INT
readmhs(const CHAR *text,struct dbsmhs *m)
{
    static CHAR line[256];
    const CHAR *v, *p;

    memset(m,0,sizeof(*m));
    while (*text != '\0') {
        take(line,sizeof(line),text,"\r\n");
        text+=upto(text,"\n");
        if (*text == '\n') {
            text++;
        }
        if (line[0] == '\0') {
            break;
        }
        if ((v=value(line,"To:")) != NULL) {
            take(m->to,sizeof(m->to),v,"@");
            if ((p=strchr(v,'@')) != NULL) {
                for (p++ ; *p == ' ' ; p++) {
                }
                take(m->addr,sizeof(m->addr),p," ");
            }
        }
        else if ((v=value(line,"From:")) != NULL) {
            if ((p=strstr(v,"MBBS:")) != NULL) {
                for (p+=5 ; *p == ' ' ; p++) {
                }
                take(m->from,sizeof(m->from),p,"}");
            }
            else {
                take(m->from,sizeof(m->from),v,"@{<");
            }
        }
        else if ((v=value(line,"Subject:")) != NULL) {
            take(m->subject,sizeof(m->subject),v,"");
        }
        else if (value(line,"Summary:") != NULL && strlen(line) > 15) {
            take(m->reply,sizeof(m->reply),line+15,"@");
        }
        else if ((v=value(line,"Attachment:")) != NULL) {
            plain(m->attach,v);
        }
        else if ((v=value(line,"Attachment-name:")) != NULL) {
            plain(m->attname,v);
        }
    }
    m->body=text;
    if (m->attach[0] == '\0') {
        strcpy(m->attach,m->attname);
    }
    if (m->attname[0] == '\0') {
        strcpy(m->attname,m->attach);
    }
    return(m->to[0] != '\0');
}
