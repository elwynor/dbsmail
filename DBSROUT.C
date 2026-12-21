/****************************************************************************
 *                                                                          *
 *   DBSMail - FidoNet mailer / tosser for Worldgroup               v2.10d  *
 *                                                                          *
 *   DBSROUT.C - option text, queues, schedules, nodelist, AreaFix, file echo text*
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
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include "DBSROUT.H"
#include "DBSCRT.H"

/*--- forum echo addresses and configured network addresses ---------------*/


/*
 * cfgword - copy next blank-delimited word
 */
static const CHAR *
cfgword(const CHAR *p, CHAR *dst, INT size)
{
    INT n=0;

    while (*p == ' ') {
        p++;
    }
    for ( ; *p != '\0' && *p != ' ' ; p++) {
        if (n < size-1) {
            dst[n++]=*p;
        }
    }
    dst[n]='\0';
    return(p);
}


/*
 * dbsParseEcho - 0 = not one of our echoes
 */
INT
dbsParseEcho(const CHAR *adr, const CHAR *prefix, struct dbsecho *e)
{
    CHAR flag[10];
    INT i;

    for ( ; *prefix != '\0' ; prefix++, adr++) {
        if (toupper((UCHAR)*adr) != toupper((UCHAR)*prefix)) {
            return(0);
        }
    }
    if (*adr++ != ':') {
        return(0);
    }
    adr=cfgword(adr,e->tag,DBS_TAGSIZ);
    adr=cfgword(adr,e->ouradr,sizeof(e->ouradr));
    cfgword(adr,flag,sizeof(flag));
    for (i=0 ; flag[i] != '\0' ; i++) {
        flag[i]=(CHAR)toupper((UCHAR)flag[i]);
    }
    e->noalias=strcmp(flag,"N") == 0 || strcmp(flag,"NO") == 0
          || strcmp(flag,"NOALIAS") == 0;
    return(e->tag[0] != '\0' && strchr(e->ouradr,':') != NULL
       && strchr(e->ouradr,'/') != NULL);
}


/*
 * dbsParseAka - 0 = unused entry
 */
INT
dbsParseAka(const CHAR *s,       /* "zone,name,address,flag" or an address */
            INT zonfrm,          /* TRUE for the first form */
            struct dbsaka *aka)  /* result */
{
    const CHAR *p;
    INT i;

    if (zonfrm) {
        for (i=0 ; i < 2 && s != NULL ; i++) {
            if ((s=strchr(s,',')) != NULL) {
                s++;
            }
        }
        if (s == NULL) {
            return(0);
        }
    }
    if ((p=strchr(s,':')) == NULL) {
        return(0);
    }
    aka->net=(SHORT)atol(p+1);
    if ((p=strchr(p,'/')) == NULL) {
        return(0);
    }
    aka->node=(SHORT)atol(p+1);
    return(1);
}

/*--- what is waiting to be sent to a system ------------------------------*/

/* A waiting packet is moved aside and listed before it is offered, so new
   mail goes into a fresh packet, and anything not confirmed as sent is
   offered again at the next session.
*/

static INT
exists(const CHAR *path)
{
    FILE *fp;

    if ((fp=fopen(path,"rb")) == NULL) {
        return(0);
    }
    fclose(fp);
    return(1);
}


/*
 * dbsQueueStage - 1 staged, 0 none, -1 failed
 */
INT
dbsQueueStage(const CHAR *packet,    /* the packet being filled */
              const CHAR *stagedir,  /* folder it is staged in (ends with a separator) */
              const CHAR *list,      /* queue list */
              ULONG serial)          /* serial number */
{
    CHAR path[DBS_QPATH];
    FILE *lf;
    INT tries;

    if (!exists(packet)) {
        return(0);
    }
    for (tries=0 ; tries < 100 ; tries++, serial++) {
        sprintf(path,"%.100s%08lX.PKT",stagedir,serial);
        if (!exists(path)) {
            break;
        }
    }
    if (tries == 100 || (lf=fopen(list,"a")) == NULL) {
        return(-1);
    }
    if (rename(packet,path) != 0) {
        fclose(lf);
        return(-1);
    }
    fprintf(lf,"D%s AS %08lX.PKT\n",path,serial);
    fclose(lf);
    return(1);
}

static INT                              /* split one line; 0 if not usable */
parse(CHAR *line, struct dbsqfile *f)
{
    CHAR *as, *p;
    UINT n;

    n=(UINT)strlen(line);
    while (n > 0 && (line[n-1] == '\n' || line[n-1] == '\r')) {
        line[--n]='\0';
    }
    if ((line[0] != 'D' && line[0] != 'K') || (as=strstr(line," AS ")) == NULL
     || as-line-1 >= DBS_QPATH || as == line+1) {
        return(0);
    }
    p=as+4;
    if (strlen(p) == 0 || strlen(p) > 12 || strchr(p,'\\') != NULL || strchr(p,'/') != NULL
     || strchr(p,':') != NULL) {
        return(0);
    }
    memset(f,0,sizeof(*f));
    memcpy(f->path,line+1,(UINT)(as-line-1));
    strcpy(f->name,p);
    f->del=line[0] == 'D';
    return(1);
}


/*
 * dbsQueueLoad - files that can be offered
 */
INT
dbsQueueLoad(const CHAR *list, struct dbsqfile *q, INT max)
{
    CHAR line[DBS_QPATH+40];
    FILE *lf;
    INT n=0;

    if ((lf=fopen(list,"r")) == NULL) {
        return(0);
    }
    while (n < max && fgets(line,sizeof(line),lf) != NULL) {
        if (parse(line,&q[n]) && exists(q[n].path)) {
            n++;
        }
    }
    fclose(lf);
    return(n);
}


/*
 * dbsqueueclean - drop sent files from the list
 */
INT
dbsqueueclean(const CHAR *list, const struct dbsqfile *q, INT n)
{
    CHAR line[DBS_QPATH+40], tmp[DBS_QPATH+8], *dot, *slash;
    static struct dbsqfile f;
    FILE *in, *out;
    INT i, kept=0;

    if (strlen(list) >= DBS_QPATH || (in=fopen(list,"r")) == NULL) {
        return(0);
    }
    strcpy(tmp,list);
    slash=strrchr(tmp,'\\');
    if (slash == NULL) {
        slash=strrchr(tmp,'/');
    }
    if ((dot=strrchr(tmp,'.')) != NULL && dot > slash) {
        *dot='\0';
    }
    strcat(tmp,".$$$");
    if ((out=fopen(tmp,"w")) == NULL) {
        fclose(in);
        return(0);
    }
    while (fgets(line,sizeof(line),in) != NULL) {
        if (!parse(line,&f) || !exists(f.path)) {
            continue;
        }
        for (i=0 ; i < n ; i++) {
            if (q[i].sent && strcmp(q[i].path,f.path) == 0) {
                break;
            }
        }
        if (i == n) {
            fprintf(out,"%c%s AS %s\n",f.del ? 'D' : 'K',f.path,f.name);
            kept++;
        }
        else if (f.del) {
            remove(f.path);
        }
    }
    fclose(in);
    fclose(out);
    remove(list);
    if (kept == 0) {
        remove(tmp);
    }
    else if (rename(tmp,list) != 0) {
        return(0);
    }
    return(1);
}

/*--- when mail may be sent -----------------------------------------------*/

/* DBSMail - FidoNet mailer / tosser for Worldgroup
   (C) Copyright DachshBoard Software
   DBSSCHED.C - when mail may be sent
   Hold      wait for the other system to call
   Crash     at any hour
   Normal    during the zone's mail hour
   Special   during the hours given with the route
   Portable C: used by the module and by the host-side tests.
*/


/*
 * zonetimeok - both ends count; may wrap
 */
INT
zonetimeok(UINT now,    /* time now */
           UINT start,  /* window start (the window may wrap past midnight) */
           UINT end)    /* window end */
{
    now&=~31u;                          /* ignore the seconds              */
    if (start <= end) {
        return(now >= start && now <= end);
    }
    return(now >= start || now <= end);
}

INT
validtime(INT flavor,   /* kind of window */
          UINT now,     /* time now */
          UINT start,   /* window start */
          UINT end,     /* window end */
          INT havezmh,  /* TRUE if a zone mail hour applies */
          UINT zstart,  /* zone mail hour start */
          UINT zend)    /* zone mail hour end */
{
    switch (flavor) {
    case FLV_CRASH:
        return(1);
    case FLV_NORMAL:
        return(havezmh && zonetimeok(now,zstart,zend));
    case FLV_SPECIAL:
        return(zonetimeok(now,start,end));
    }
    return(0);
}

INT
dbsFlavor(const CHAR *s)                /* the letter kept with a route    */
{
    switch (toupper((UCHAR)*s)) {
    case 'H':
        return(FLV_HOLD);
    case 'C':
        return(FLV_CRASH);
    case 'S':
        return(FLV_SPECIAL);
    }
    return(FLV_NORMAL);
}

INT
dbsWeekDay(UINT date)
{
    static const INT t[]={0,3,2,5,0,3,5,1,4,6,2,4};
    INT y=1980+(INT)(date >> 9), m=(INT)((date >> 5)&15), d=(INT)(date&31);

    if (m < 1 || m > 12) {
        return(0);
    }
    if (m < 3) {
        y--;
    }
    return((y+y/4-y/100+y/400+t[m-1]+d)%7);
}

INT
dbsPollDue(const struct dbspollrec *p, UINT now, UINT date)
{
    INT i, day=dbsWeekDay(date);

    if (p->date != 0 && p->date != date) {
        return(-1);                     /* a one-off for another day       */
    }
    for (i=0 ; i <= day ; i++) {
        if (p->days[i] == '\0') {       /* short or empty: every day       */
            break;
        }
        if (i == day && (p->days[i] == '-' || p->days[i] == '.')) {
            return(0);                  /* not this weekday: still waiting */
        }
    }
    return(now >= p->time);
}

/*--- DBSFix / AreaFix requests from downlinks ----------------------------*/

/* 2.10d: a link needs a password before it can change anything.
*/


/*
 * add - append to the reply, bounded
 */
static VOID
add(CHAR *reply, const CHAR *s)
{
    UINT n=strlen(reply);

    while (*s != '\0' && n < DBS_FIXREPLY-1) {
        reply[n++]=*s++;
    }
    reply[n]='\0';
}


/*
 * detail - one "%20s ... Added" line
 */
static VOID
detail(CHAR *reply, const CHAR *fmt, const CHAR *tag)
{
    static CHAR line[400];

    if (strlen(fmt) < 200) {
        sprintf(line,fmt,tag);
        add(reply,line);
    }
}

static const CHAR *
fixword(const CHAR *p, CHAR *dst, INT size)
{
    INT n=0;

    while (*p == ' ') {
        p++;
    }
    for ( ; (UCHAR)*p > ' ' ; p++) {
        if (n < size-1) {
            dst[n++]=(CHAR)toupper((UCHAR)*p);
        }
    }
    dst[n]='\0';
    return(p);
}


/*
 * request - one "+TAG" or "-TAG" line
 */
static VOID
request(const CHAR *line,               /* one "+TAG" or "-TAG" line */
        const struct dbsnode *from,     /* the requesting node */
        const struct dbsfixtext *text,  /* reply texts */
        const struct dbsfixops *ops,    /* operations to carry out */
        CHAR *reply)                    /* reply message */
{
    CHAR tag[DBS_TAGSIZ];
    CHAR uplink[DBS_UPLSIZ];
    INT remove=*line == '-';

    if (*line == '+' || *line == '-') {
        line++;
    }
    fixword(line,tag,sizeof(tag));
    if (tag[0] == '\0') {
        return;
    }
    if (remove) {
        if (ops->connected(tag,from) && ops->disconnect(tag,from)) {
            detail(reply,text->removed,tag);
        }
        else {
            detail(reply,text->notconnected,tag);
        }
        return;
    }
    if (ops->connected(tag,from)) {
        detail(reply,text->already,tag);
        return;
    }
    uplink[0]='\0';
    if (!ops->allowed(tag,uplink)) {
        detail(reply,text->nonexistent,tag);
        return;
    }
    if (!ops->carried(tag) && uplink[0] != '\0') {
        ops->askuplink(tag,uplink);
        if (ops->connect(tag,from)) {
            detail(reply,text->forwarded,tag);
        }
        return;
    }
    if (ops->connect(tag,from)) {
        detail(reply,text->added,tag);
    }
}

INT
dbsFix(const CHAR *subject,            /* "password [-Q] [-HELP]" */
       const CHAR *body,               /* lines ending "---" */
       const CHAR *password,           /* password configured for the link */
       const struct dbsnode *from,     /* the requesting node */
       const struct dbsfixtext *text,  /* reply texts */
       const struct dbsfixops *ops,    /* operations to carry out */
       CHAR *reply)                    /* reply message */
{
    CHAR given[40], option[20], line[DBS_TAGSIZ+4];
    CHAR want[40];
    INT help=0, query=0, any=0;
    INT n;

    reply[0]='\0';
    fixword(password,want,sizeof(want));
    subject=fixword(subject,given,sizeof(given));
    if (want[0] == '\0' || strcmp(given,want) != 0) {
        add(reply,text->badpass);
        return(DBSFIX_BADPASS);
    }
    for (;;) {
        subject=fixword(subject,option,sizeof(option));
        if (option[0] == '\0') {
            break;
        }
        if (strcmp(option,"-Q") == 0 || strcmp(option,"-L") == 0) {
            query=1;
        }
        else if (strcmp(option,"-H") == 0 || strcmp(option,"-HELP") == 0) {
            help=1;
        }
    }
    add(reply,text->header);
    while (*body != '\0' && strncmp(body,"---",3) != 0) {
        for (n=0 ; *body != '\0' && *body != '\r' && *body != '\n' ; body++) {
            if (n < (INT)sizeof(line)-1) {
                line[n++]=*body;
            }
        }
        line[n]='\0';
        while (*body == '\r' || *body == '\n') {
            body++;
        }
        if (line[0] == '\001' || line[0] == '\0') {
            continue;
        }
        if (strncmp(line,"---",3) == 0) {
            break;
        }
        if (strcmp(line,"%HELP") == 0) {
            help=1;
        }
        else if (strcmp(line,"%QUERY") == 0 || strcmp(line,"%LIST") == 0) {
            query=1;
        }
        else if (line[0] != '%') {
            request(line,from,text,ops,reply);
            any=1;
        }
    }
    if (query) {
        add(reply,"\rYou are receiving:\r");
        n=strlen(reply);
        ops->list(from,reply+n,DBS_FIXREPLY-n);
    }
    if (help || (!any && !query)) {
        add(reply,text->help);
    }
    add(reply,text->trailer);
    return(DBSFIX_DONE);
}

/*--- file requests (see DBSFREQ.H).  Portable. ---------------------------*/

/* DBSMail - FidoNet mailer / tosser for Worldgroup
   (C) Copyright DachshBoard Software
   DBSFREQ.C - file requests (see DBSFREQ.H).  Portable.
*/

static INT
reqsame(const CHAR *a, const CHAR *b)
{
    while (*a != '\0' && toupper((UCHAR)*a)
                     == toupper((UCHAR)*b)) {
        a++;
        b++;
    }
    return(*a == '\0' && *b == '\0');
}

static const CHAR *
reqword(const CHAR *p, CHAR *out, UINT size)
{
    UINT n=0;

    while (*p == ' ' || *p == '\t') {
        p++;
    }
    while ((UCHAR)*p > ' ') {
        if (n < size-1) {
            out[n++]=*p;
        }
        else {
            n=size;                     /* too long: the word is spoiled   */
        }
        p++;
    }
    if (n >= size) {
        n=0;
    }
    out[n]='\0';
    return(p);
}

static INT
plain(const CHAR *s)                    /* an ordinary DOS file name       */
{
    static const CHAR *devices[]={"CON","PRN","AUX","NUL","COM1","COM2",
                            "COM3","COM4","LPT1","LPT2","LPT3",
                            "CLOCK$"};
    CHAR base[9];
    INT n=0, ext=-1, i;

    for ( ; *s != '\0' ; s++) {
        if (*s == '.') {
            if (ext >= 0 || n == 0) {
                return(0);
            }
            ext=0;
            continue;
        }
        if (!isalnum((UCHAR)*s)
         && strchr("_-~!#$%&'()@^{}",*s) == NULL) {
            return(0);
        }
        if (ext >= 0) {
            if (++ext > 3) {
                return(0);
            }
        }
        else {
            if (n == 8) {
                return(0);
            }
            base[n++]=*s;
        }
    }
    base[n]='\0';
    for (i=0 ; i < (INT)(sizeof(devices)/sizeof(devices[0])) ; i++) {
        if (reqsame(base,devices[i])) {
            return(0);
        }
    }
    return(n > 0);
}

INT
dbsReqParse(const CHAR *line, CHAR *name, CHAR *pw)
{
    CHAR first[REQNAME+2], second[REQPW+2];

    line=reqword(line,first,sizeof(first));
    reqword(line,second,sizeof(second));
    if (strlen(first) >= REQNAME || !plain(first)) {
        return(0);
    }
    DBSSTRCPY(name,REQNAME,first);
    pw[0]='\0';
    if (second[0] == '!' && strlen(second+1) < REQPW) {
        DBSSTRCPY(pw,REQPW,second+1);
    }
    return(1);
}

INT
dbsReqPath(const CHAR *folder,  /* request folder */
           const CHAR *name,    /* file name asked for */
           const CHAR *pw,      /* password given */
           CHAR *path,          /* full path out */
           UINT size)           /* its size */
{
    CHAR dir[80], need[REQPW+2];
    UINT len;

    folder=reqword(folder,dir,sizeof(dir));
    reqword(folder,need,sizeof(need));
    len=strlen(dir);
    if (len == 0 || len+strlen(name)+2 > size || !plain(name)
     || (need[0] != '\0' && !reqsame(need,pw))) {
        return(0);
    }
    DBSSTRCPY(path,strlen(dir)+1,dir);
    if (path[len-1] != '\\' && path[len-1] != '/') {
        DBSSTRCAT(path,strlen(path)+2,"\\");
    }
    DBSSTRCAT(path,strlen(path)+strlen(name)+1,name);
    return(1);
}

/*--- file echo .TIC control files.  Portable. ----------------------------*/

/* DBSMail - FidoNet mailer / tosser for Worldgroup
   (C) Copyright DachshBoard Software
   DBSTIC.C - file echo .TIC control files.  Portable.
   Start with a CRC of 0 and feed dbscrc32() the file a piece at a time.
*/

static INT
ticword(const CHAR **line, const CHAR *key) /* does the line start with key?   */
{
    const CHAR *p=*line;

    while (*key != '\0') {
        if (toupper((UCHAR)*p++) != *key++) {
            return(0);
        }
    }
    if (*p != '\0' && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') {
        return(0);
    }
    if (*p == ' ' || *p == '\t') {
        p++;
    }
    *line=p;
    return(1);
}

static VOID
value(CHAR *to, const CHAR *from, UINT size)
{
    UINT n=0;

    while (*from != '\0' && *from != '\r' && *from != '\n' && n < size-1) {
        to[n++]=*from++;
    }
    while (n > 0 && (to[n-1] == ' ' || to[n-1] == '\t')) {
        n--;
    }
    to[n]='\0';
}

static VOID
describe(struct dbstic *t, const CHAR *p)
{
    UINT n=strlen(t->desc);

    while (*p != '\0' && *p != '\r' && *p != '\n' && n < TICDESC-2) {
        if ((UCHAR)*p >= ' ') {
            t->desc[n++]=*p;
        }
        p++;
    }
    t->desc[n++]='\r';
    t->desc[n]='\0';
}

VOID
dbsTicStart(struct dbstic *t)
{
    memset(t,0,sizeof(*t));
}

VOID
dbsTicLine(struct dbstic *t, const CHAR *line)
{
    CHAR name[TICNAME], pw[20], text[40];

    if (ticword(&line,"FILE")) {
        t->file[0]='\0';
        value(text,line,sizeof(text));
        if (strchr(text,' ') == NULL && dbsReqParse(text,name,pw)) {
            strcpy(t->file,name);
        }
    }
    else if (ticword(&line,"AREA")) {
        value(t->area,line,sizeof(t->area));
    }
    else if (ticword(&line,"FROM")) {
        value(t->from,line,sizeof(t->from));
    }
    else if (ticword(&line,"PW")) {
        value(t->pw,line,sizeof(t->pw));
    }
    else if (ticword(&line,"CRC")) {
        t->crc=strtol(line,NULL,16);
        if (strlen(line) >= 8) {        /* strtol stops at 7FFFFFFF        */
            INT i;
            ULONG v=0;

            for (i=0 ; i < 8 && isxdigit((UCHAR)line[i]) ; i++) {
                v=v*16+(isdigit((UCHAR)line[i])
                    ? line[i]-'0' : toupper((UCHAR)line[i])-'A'+10);
            }
            t->crc=v;
        }
        t->hascrc=1;
    }
    else if (ticword(&line,"SIZE")) {
        t->size=atol(line);
        t->hassize=1;
    }
    else if (ticword(&line,"LDESC")) {  /* the long one wins over Desc     */
        if (!t->haslong) {
            t->desc[0]='\0';
            t->haslong=1;
        }
        describe(t,line);
    }
    else if (ticword(&line,"DESC") && !t->haslong) {
        describe(t,line);
    }
}

INT
dbsTicDone(struct dbstic *t)
{
    return(t->file[0] != '\0' && t->area[0] != '\0');
}

ULONG
dbscrc32(ULONG crc, const VOID *p, UINT n)
{
    static ULONG table[256];
    const UCHAR *s=p;

    if (table[1] == 0) {
        UINT i, k;

        for (i=0 ; i < 256 ; i++) {
            ULONG c=i;

            for (k=0 ; k < 8 ; k++) {
                c=c&1 ? 0xEDB88320UL^(c>>1) : c>>1;
            }
            table[i]=c;
        }
    }
    crc=~crc&0xFFFFFFFFUL;
    while (n-- > 0) {
        crc=table[(UINT)((crc^*s++)&0xFF)]^(crc>>8);
    }
    return(~crc&0xFFFFFFFFUL);
}

/*--- see DBSTOOL.H.  Portable. -------------------------------------------*/

/* DBSMail - FidoNet mailer / tosser for Worldgroup
   (C) Copyright DachshBoard Software
   DBSTOOL.C - see DBSTOOL.H.  Portable.
*/

static const CHAR *
blank(const CHAR *p)
{
    while (*p == ' ' || *p == '\t') {
        p++;
    }
    return(p);
}

static const CHAR *
toolword(const CHAR *p, CHAR *to, UINT size)
{
    UINT n=0;

    for (p=blank(p) ; (UCHAR)*p > ' ' ; p++) {
        if (n < size-1) {
            to[n++]=*p;
        }
    }
    to[n]='\0';
    return(p);
}

/*
 * tooladr - "z:n/f.p", "n/f", "f" or ".p"
 */
static INT
tooladr(const CHAR *s, struct dbsnode *a)
{
    ULONG v=0;
    INT digits=0, point=0;

    a->point=0;
    for ( ; ; s++) {
        if (isdigit((UCHAR)*s)) {
            v=v*10+(*s-'0');
            digits++;
            if (v > 65535UL) {
                return(0);
            }
            continue;
        }
        if (digits == 0 && !(*s == '.' && !point)) {
            return(0);
        }
        if (point) {
            a->point=(USHORT)v;
        }
        else if (*s == ':') {
            a->zone=(USHORT)v;
        }
        else if (*s == '/') {
            a->net=(USHORT)v;
        }
        else if (digits > 0) {
            a->node=(USHORT)v;
        }
        if (*s == '\0') {
            return(1);
        }
        if (*s == '.') {
            point=1;
        }
        else if (*s != ':' && *s != '/') {
            return(0);
        }
        v=0;
        digits=0;
    }
}

INT
dbsAreasLine(const CHAR *line,      /* line to read */
             UINT defzone,          /* zone when none is given */
             CHAR *tag,             /* area tag out */
             struct dbsnode *list,  /* feed list out */
             INT max)               /* room in the list */
{
    CHAR w[TOOLTAG];
    struct dbsnode a;
    INT n=0;

    line=blank(line);
    if (*line == ';' || *line == '-' || strstr(line," ! ") != NULL) {
        return(0);                      /* comment or the title line       */
    }
    line=toolword(line,w,sizeof(w));    /* where the messages were kept    */
    line=toolword(line,tag,TOOLTAG);
    if (tag[0] == '\0') {
        return(0);
    }
    memset(&a,0,sizeof(a));
    a.zone=(USHORT)defzone;
    for (line=toolword(line,w,sizeof(w)) ; w[0] != '\0' && w[0] != ';' && n < max ;
        line=toolword(line,w,sizeof(w))) {
        if (tooladr(w,&a) && a.zone != 0 && a.net != 0) {
            list[n++]=a;
        }
    }
    return(n);
}

static UINT
le(const UCHAR *p)
{
    return(p[0]|(p[1]<<8));
}

static VOID
toolfld(CHAR *to, const UCHAR *from, UINT size)
{
    memcpy(to,from,size);
    to[size]='\0';
}

VOID
dbsStoredHeader(const UCHAR *h, UINT zone, struct dbsstored *m)
{
    memset(m,0,sizeof(*m));
    toolfld(m->from,h,35);
    toolfld(m->to,h+36,35);
    toolfld(m->subject,h+72,71);
    toolfld(m->date,h+144,19);
    m->dest.node=(USHORT)le(h+166);
    m->orig.node=(USHORT)le(h+168);
    m->orig.net=(USHORT)le(h+172);
    m->dest.net=(USHORT)le(h+174);
    m->orig.zone=m->dest.zone=(USHORT)zone;
    m->attr=le(h+186);
}

/*
 * tooltext - skip or copy a NUL-ended field
 */
static INT
tooltext(FILE *in, CHAR *to, UINT size)
{
    UINT n=0;
    INT c;

    while ((c=getc(in)) != EOF && c != '\0') {
        if (n+1 < size) {
            to[n++]=(CHAR)(c < ' ' ? ' ' : c);
        }
    }
    if (size > 0) {
        to[n]='\0';
    }
    return(c != EOF);
}

INT
dbsPktList(FILE *in, FILE *out)
{
    UCHAR h[58];
    CHAR date[20], to[36], from[36], subj[72];
    INT n=0, skip;

    if (fread(h,1,58,in) != 58 || le(h+18) != 2) {
        return(-1);
    }
    fprintf(out,"\nPacket from %u:%u/%u.%u to %u:%u/%u.%u\n",
          le(h+46) ? le(h+46) : le(h+34),le(h+20),le(h),le(h+50),
          le(h+48) ? le(h+48) : le(h+36),le(h+22),le(h+2),le(h+52));
    while (fread(h,1,14,in) == 14 && le(h) == 2) {
        if (!tooltext(in,date,sizeof(date)) || !tooltext(in,to,sizeof(to))
         || !tooltext(in,from,sizeof(from)) || !tooltext(in,subj,sizeof(subj))) {
            break;
        }
        n++;
        fprintf(out,"%3d %u/%u %s -> %u/%u %s  attr %04X\n    %s  %s\n",n,
              le(h+6),le(h+2),from,le(h+8),le(h+4),to,le(h+10),date,subj);
        skip=tooltext(in,subj,0);
        if (!skip) {
            break;
        }
    }
    fprintf(out,"%d message(s)\n",n);
    return(n);
}

/*--- turning BBS messages into FidoNet messages (from snddbs and ---------*/

/*
 * wordlen - length of the first word
 */
static UINT
wordlen(const CHAR *s)
{
    UINT n=0;

    while (s[n] != '\0' && s[n] != ' ') {
        n++;
    }
    return(n);
}

static const CHAR *
expnum(const CHAR *p, USHORT *n)
{
    ULONG v=0;
    INT digits=0;

    while (isdigit((UCHAR)*p) && digits < 6) {
        v=v*10+(*p++-'0');
        digits++;
    }
    if (digits == 0 || v > 0x7FFFUL) {
        return(NULL);
    }
    *n=(USHORT)v;
    return(p);
}


/*
 * nodeaddress - all of s is "z:n/f[.p]"
 */
INT
nodeaddress(const CHAR *s, struct dbsnode *n)
{
    const CHAR *p;

    n->point=0;
    if ((p=expnum(s,&n->zone)) == NULL || *p != ':'
     || (p=expnum(p+1,&n->net)) == NULL || *p != '/'
     || (p=expnum(p+1,&n->node)) == NULL
     || (*p == '.' && (p=expnum(p+1,&n->point)) == NULL)) {
        return(0);
    }
    while (*p == ' ') {
        p++;
    }
    return(*p == '\0');
}


/*
 * dbsParseDest - "Name@z:n/f[.p]" or an address
 */
INT
dbsParseDest(const CHAR *s,      /* destination text */
             CHAR *name,         /* name out (DBS_NAMSIZ; "" if none given) */
             struct dbsnode *n)  /* address out */
{
    const CHAR *at=strrchr(s,'@');
    UINT len=0;

    if (at != NULL) {
        while (*s == ' ') {
            s++;
        }
        len=(UINT)(at-s);
        while (len > 0 && s[len-1] == ' ') {
            len--;
        }
        if (len >= DBS_NAMSIZ) {
            len=DBS_NAMSIZ-1;
        }
        memcpy(name,s,len);
        s=at+1;
    }
    name[len]='\0';
    while (*s == ' ') {
        s++;
    }
    return(nodeaddress(s,n));
}


/*
 * isvalfido - netmail or echo address?
 */
INT
isvalfido(const CHAR *s)
{
    CHAR name[DBS_NAMSIZ];
    CHAR word[40];
    struct dbsnode n;
    UINT len;

    if (dbsParseDest(s,name,&n)) {
        return(1);
    }
    if (strchr(s,'@') != NULL) {
        return(0);
    }
    len=wordlen(s);
    if (len == 0 || len >= 80) {
        return(0);
    }
    for (s+=len ; *s == ' ' ; s++) {
    }
    len=wordlen(s);
    if (len == 0 || len >= sizeof(word)) {
        return(0);
    }
    memcpy(word,s,len);
    word[len]='\0';
    return(nodeaddress(word,&n));
}

static UINT
put(CHAR *buf, UINT size, UINT len, const CHAR *s, UINT max)
{
    while (*s != '\0' && max-- > 0 && len < size) {
        buf[len++]=*s++;
    }
    return(len);
}

/*
 * expfld - a NUL-terminated header field
 */
static UINT
expfld(CHAR *buf, UINT size, UINT len, const CHAR *s, UINT max)
{
    len=put(buf,size,len,s,max-1);
    if (len < size) {
        buf[len++]='\0';
    }
    return(len);
}

static VOID
expadr(CHAR *s, const struct dbsnode *n)
{
    dbsputf(s,"%u:%u/%u",n->zone,n->net,n->node);
    if (n->point != 0) {
        dbsputf(s+strlen(s),".%u",n->point);
    }
}

static VOID
word16(CHAR *p, UINT v)
{
    p[0]=(CHAR)(v&0xFF);
    p[1]=(CHAR)(v >> 8);
}


/*
 * dbsCompose - length with the NUL, 0 = no fit
 */
UINT
dbsCompose(const struct dbsoutmsg *m,  /* message to pack */
           CHAR *buf,                  /* packed message, FTS-0001 */
           UINT size,                  /* its size */
           UINT *textat)               /* where the text starts in it */
{
    static const CHAR *mon="JanFebMarAprMayJunJulAugSepOctNovDec";
    CHAR line[200], from[30], origin[80];
    const CHAR *p;
    UINT len=14, n;

    if (size < 200) {
        return(0);
    }
    word16(buf,2);
    word16(buf+2,m->from.node);
    word16(buf+4,m->area == NULL ? m->to.node : m->from.node);
    word16(buf+6,m->from.net);
    word16(buf+8,m->area == NULL ? m->to.net : m->from.net);
    word16(buf+10,m->attr);
    word16(buf+12,0);
    sprintf(line,"%02d %.3s %02d  %02d:%02d:%02d",m->when.day,
          mon+(m->when.month-1)*3,m->when.year%100,m->when.hour,
          m->when.minute,m->when.second);
    len=expfld(buf,size,len,line,20);
    len=expfld(buf,size,len,m->toname,DBS_NAMSIZ);
    len=expfld(buf,size,len,m->fromname,DBS_NAMSIZ);
    len=expfld(buf,size,len,m->subject,DBS_SUBSIZ);
    *textat=len;
    expadr(from,&m->from);
    if (m->area != NULL) {
        len=put(buf,size,len,"AREA:",5);
        len=put(buf,size,len,m->area,79);
        len=put(buf,size,len,"\r",1);
    }
    else {
        sprintf(line,"\001INTL %u:%u/%u %u:%u/%u\r",m->to.zone,m->to.net,
              m->to.node,m->from.zone,m->from.net,m->from.node);
        if (m->from.point != 0) {
            dbsputf(line+strlen(line),"\001FMPT %u\r",m->from.point);
        }
        if (m->to.point != 0) {
            dbsputf(line+strlen(line),"\001TOPT %u\r",m->to.point);
        }
        len=put(buf,size,len,line,sizeof(line));
    }
    sprintf(line,"\001MSGID: %s %08lx\r\001%s: DBSMail %.12s\r",from,m->serial,
          m->area != NULL ? "TID" : "PID",m->version);
    len=put(buf,size,len,line,sizeof(line));

    for (p=m->text ; *p != '\0' && len < size ; p++) {
        if (*p == '\r' || *p == '\n') {
            buf[len++]='\r';
            if (*p == '\r' && p[1] == '\n') {
                p++;
            }
        }
        else if (*p != '\001') {        /* users cannot add control lines  */
            buf[len++]=*p;
        }
    }
    if (len > 0 && len < size && buf[len-1] != '\r') {
        buf[len++]='\r';
    }
    if (m->tear != NULL && *m->tear != '\0') {
        sprintf(line,"\r--- %.75s",m->tear);
    }
    else {
        sprintf(line,"\r--- DBSMail %.12s",m->version);
    }
    for (n=1 ; line[n] != '\0' ; n++) { /* one line only                   */
        if ((UCHAR)line[n] < ' ') {
            line[n]=' ';
        }
    }
    strcat(line,"\r");
    len=put(buf,size,len,line,sizeof(line));
    n=(UINT)strlen(from)+14;            /* keep the line within 79         */
    sprintf(origin,"%.*s",(INT)(79-n),m->origin);
    sprintf(line," * Origin: %s (%s)\r",origin,from);
    len=put(buf,size,len,line,sizeof(line));
    if (len >= size) {
        return(0);
    }
    buf[len++]='\0';
    return(len);
}


/*
 * findrouteaddress - which system gets the packet
 */
VOID
findrouteaddress(struct dbsnode *hop,                                        /* next hop out */
                 const struct dbsnode *dest,                                 /* final destination */
                 INT (*find)(const struct dbsnode *pat,struct dbsnode *to))  /* node lookup function */
{
    struct dbsnode pat;
    INT i;

    for (i=0 ; i < 5 ; i++) {
        pat=*dest;
        switch (i) {
        case 1:                         /* any point of the node           */
            pat.point=0xFFFF;
            break;
        case 2:                         /* the whole net                   */
            pat.node=0xFFFF;
            pat.point=0;
            break;
        case 3:                         /* the whole zone                  */
            pat.net=0xFFFF;
            pat.node=pat.point=0;
            break;
        case 4:                         /* everything                      */
            pat.zone=0xFFFF;
            pat.net=pat.node=pat.point=0;
            break;
        }
        if (find(&pat,hop) && hop->net != 0) {
            return;
        }
    }
    *hop=*dest;
}

/*--- reading nodelists and applying nodediffs (FTS-5000) -----------------*/

/* DBSMail - FidoNet mailer / tosser for Worldgroup
   (C) Copyright DachshBoard Software
   DBSNLIST.C - reading nodelists and applying nodediffs (FTS-5000)
   What is kept of a line, and how, follows earlier DBSMail versions:
   private, held and down systems are left out, underscores become spaces
   and text fields are cut at 19 characters.
   Portable C: used by the module and by the host-side tests.
*/

static INT
nlsame(const CHAR *a, const CHAR *b, INT n) /* field a[0..n) is word b?    */
{
    INT i;

    for (i=0 ; i < n && b[i] != '\0' ; i++) {
        if (toupper((UCHAR)a[i]) != toupper((UCHAR)b[i])) {
            return(0);
        }
    }
    return(i == n && b[i] == '\0');
}

static const CHAR *
nlfld(const CHAR *p, INT *len)          /* length, and the next field      */
{
    INT n=0;

    while (p[n] != '\0' && p[n] != ',' && p[n] != '\r' && p[n] != '\n') {
        n++;
    }
    *len=n;
    return(p[n] == ',' ? p+n+1 : p+n);
}

static VOID
nltext(CHAR *to, const CHAR *from, INT n)
{
    INT i;

    if (n > NL_FIELD-1) {
        n=NL_FIELD-1;
    }
    for (i=0 ; i < n ; i++) {
        to[i]=(from[i] == '_') ? ' ' : from[i];
    }
}

static UINT
nlnum(const CHAR *p, INT n)             /* 0 to 65535, else 65535+1        */
{
    LONG v=0;
    INT i;

    for (i=0 ; i < n ; i++) {
        if (!isdigit((UCHAR)p[i]) || v > 6553L) {
            return(0);
        }
        v=v*10+(p[i]-'0');
    }
    return(v > 65535L ? 0 : (UINT)v);
}

VOID
dbsNlStart(struct dbsnl *s, UINT want)
{
    s->zone=s->net=s->node=0;
    s->want=want;
}


/*
 * dbsNlLine - 1 when r holds a system
 */
INT
dbsNlLine(struct dbsnl *s,       /* nodelist state */
          const CHAR *line,      /* line to read */
          struct dbsnoderec *r)  /* node record out */
{
    const CHAR *kw, *num, *name, *town, *sysop, *phone, *p;
    INT nkw, nnum, nname, ntown, nsysop, nphone, nbaud, n;
    UINT v;
    UCHAR flags=0;
    UINT point=0;
    INT skip=0;

    if (*line == ';' || *line == '\x1a') {
        return(0);
    }
    kw=line;
    num=nlfld(kw,&nkw);
    name=nlfld(num,&nnum);
    town=nlfld(name,&nname);
    sysop=nlfld(town,&ntown);
    phone=nlfld(sysop,&nsysop);
    p=nlfld(phone,&nphone);
    p=nlfld(p,&nbaud);
    v=nlnum(num,nnum);
    if (v == 0) {
        return(0);
    }
    if (nkw == 0) {
        s->node=v;
    }
    else if (nlsame(kw,"Zone",nkw)) {
        s->zone=s->net=v;
        s->node=0;
        flags=NL_ZONE;
    }
    else if (nlsame(kw,"Region",nkw)) {
        s->net=v;
        s->node=0;
        flags=NL_REGION;
    }
    else if (nlsame(kw,"Host",nkw)) {
        s->net=v;
        s->node=0;
        flags=NL_HOST;
    }
    else if (nlsame(kw,"Hub",nkw)) {
        s->node=v;
        flags=NL_HUB;
    }
    else if (nlsame(kw,"Point",nkw)) {
        point=v;
    }
    else {                              /* Pvt, Hold, Down and the like    */
        s->node=v;
        skip=1;
    }
    while (*p != '\0' && *p != '\r' && *p != '\n') {
        const CHAR *f=p;

        p=nlfld(p,&n);
        if (nlsame(f,"CM",n)) {
            flags|=NL_CM;
        }
    }
    if (skip || s->zone == 0 || (s->want != 0 && s->want != s->zone)) {
        return(0);
    }
    memset(r,0,sizeof(*r));
    r->zone=(USHORT)s->zone;
    r->net=(USHORT)s->net;
    r->node=(USHORT)s->node;
    r->point=(USHORT)point;
    r->flags=flags;
    nltext(r->name,name,nname);
    nltext(r->sysop,sysop,nsysop);
    nltext(r->phone,phone,nphone);
    return(1);
}

static USHORT
crcline(USHORT crc, const CHAR *p)
{
    INT i;

    while (*p != '\0') {
        crc^=(USHORT)((UCHAR)*p++ << 8);
        for (i=0 ; i < 8 ; i++) {
            crc=(USHORT)((crc&0x8000) ? (crc << 1)^0x1021 : crc << 1);
        }
    }
    return(crc);
}

static INT
getline1(FILE *fp, CHAR *line)          /* 0 at the end of the file        */
{
    if (fgets(line,NL_LINE,fp) == NULL || line[0] == '\x1a') {
        return(0);
    }
    return(1);
}

static VOID
removecrlf(CHAR *p)                     /* drop the end of line            */
{
    while (*p != '\0' && *p != '\r' && *p != '\n') {
        p++;
    }
    *p='\0';
}

VOID
dbsDiffClose(struct dbsdiff *d)
{
    if (d->old != NULL) {
        fclose(d->old);
    }
    if (d->diff != NULL) {
        fclose(d->diff);
    }
    if (d->out != NULL) {
        fclose(d->out);
    }
    d->old=d->diff=d->out=NULL;
}

INT
dbsDiffOpen(struct dbsdiff *d,  /* diff state */
            const CHAR *old,    /* old nodelist */
            const CHAR *diff,   /* nodelist difference */
            const CHAR *out)    /* new nodelist */
{
    CHAR first[NL_LINE];

    memset(d,0,sizeof(*d));
    if ((d->old=fopen(old,"rb")) == NULL || (d->diff=fopen(diff,"rb")) == NULL
     || !getline1(d->old,first) || !getline1(d->diff,d->line)) {
        dbsDiffClose(d);
        return(-1);
    }
    removecrlf(first);
    removecrlf(d->line);
    if (strcmp(first,d->line) != 0) {   /* the diff names its list         */
        dbsDiffClose(d);
        return(-2);
    }
    rewind(d->old);
    if ((d->out=fopen(out,"wb")) == NULL) {
        dbsDiffClose(d);
        return(-1);
    }
    return(0);
}

static INT
fail(struct dbsdiff *d, const CHAR *out)
{
    dbsDiffClose(d);
    remove(out);
    return(-1);
}

static INT
emit(struct dbsdiff *d)                 /* write d->line, keep the CRC     */
{
    CHAR *p;

    if (d->lines++ == 0) {              /* ";A ... : 12345" gives the CRC  */
        if ((p=strrchr(d->line,':')) != NULL) {
            d->want=(USHORT)atol(p+1);
            d->hascrc=1;
        }
    }
    else {
        d->crc=crcline(d->crc,d->line);
    }
    return(fputs(d->line,d->out) != EOF);
}

INT
dbsDiffStep(struct dbsdiff *d, INT maxlines, const CHAR *out)
{
    while (maxlines-- > 0) {
        if (d->copy > 0) {
            if (!getline1(d->old,d->line) || !emit(d)) {
                return(fail(d,out));
            }
            d->copy--;
        }
        else if (d->del > 0) {
            if (!getline1(d->old,d->line)) {
                return(fail(d,out));
            }
            d->del--;
        }
        else if (d->add > 0) {
            if (!getline1(d->diff,d->line) || !emit(d)) {
                return(fail(d,out));
            }
            d->add--;
        }
        else if (!getline1(d->diff,d->line)) {
            if (d->lines == 0 || (d->hascrc && d->crc != d->want)) {
                return(fail(d,out));
            }
            if (fputc('\x1a',d->out) == EOF || fflush(d->out) != 0) {
                return(fail(d,out));
            }
            dbsDiffClose(d);
            return(0);
        }
        else {
            LONG n=atol(d->line+1);

            if (n <= 0) {
                return(fail(d,out));
            }
            switch (d->line[0]) {
            case 'A':
                d->add=n;
                break;
            case 'C':
                d->copy=n;
                break;
            case 'D':
                d->del=n;
                break;
            default:
                return(fail(d,out));
            }
        }
    }
    return(1);
}
