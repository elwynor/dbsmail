/****************************************************************************
 *                                                                          *
 *   DBSMail - FidoNet mailer / tosser for Worldgroup               v2.10e  *
 *                                                                          *
 *   DBSUTIL.C - polls, nightly upkeep, files, online settings, nodelist use*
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

#include "gcomm.h"
#include "majorbbs.h"
#ifndef __MSDOS__
#undef FAR                              /* as TCPIP.H takes WINDOWS.H     */
#define _OLE2_H_
#include <windows.h>
#undef FAR
#define FAR
#endif
#include "dbstoss.h"
#include "dbsrout.h"
#include "dbsmod.h"
#include "usracc.h"
#include "dfaapi.h"
#include "locknkey.h"
#include "fsdbbs.h"
#include "galfilh.h"
#include "dbszip.h"
#include "dbsnewnl.h"
#include "DBSCRT.H"

/*--- deciding whom to call: waiting mail (by its route's flavor and t ----*/

/* DBSMail - FidoNet mailer / tosser for Worldgroup
   (C) Copyright DachshBoard Software
   DBSPOLL.C - deciding whom to call: waiting mail (by its route's flavor
   and the zone mail hour), requested polls and scheduled polls
   Poll files are kept as earlier versions kept them, in <outbound>\POLLS:
   0nnnnnnn    a scheduled poll, waiting
   1nnnnnnn    done for today
   2nnnnnnn    not for today
   POLLS       requested polls, "zone:net/node.point tries"
   MAINTIME    the day the files were last set back to waiting
*/

#define DEFFLV      24
#define AUTOPOLL    25
#define NODENO01    71                  /* four options per list           */
#define STRTHR01    73
#define ENDHR01     74
#define NHOURS      10
#define MAXPOLLS    40

static struct zmh {
    INT used;
    UINT zone, start, end;              /* zone 0: any other zone          */
} *hours;

static INT defflv=FLV_HOLD;
static ULONG autopoll=600;

static VOID
pollpath(CHAR *path,        /* path out */
         const CHAR *name)  /* file in the POLLS folder */
{
    dbsprintf(path,121,"%.100s\\POLLS\\%.12s",outbound,name);
}

ULONG
dbsAutoPoll(VOID)                       /* seconds between attempts        */
{
    return(autopoll);
}

static GBOOL
exists(const CHAR *path)
{
    FILE *f;

    if ((f=fopen(path,FOPRB)) == NULL) {
        return(FALSE);
    }
    fclose(f);
    return(TRUE);
}

static GBOOL
mailwaiting(const struct dbsnode *node)
{
    CHAR path[DBS_QPATH], name[DBS_PKTNAMSIZ];

    mailname2(node,name);
    sprintf(path,"%.100s%s",passdir,name);
    if (exists(path)) {
        return(TRUE);
    }
    sprintf(path,"%.100s\\%s",outbound,name);
    return(exists(path));
}

static const struct zmh *
mailhour(UINT zone)
{
    const struct zmh *any=NULL;
    INT i;

    for (i=0 ; i < NHOURS ; i++) {
        if (!hours[i].used) {
            continue;
        }
        if (hours[i].zone == zone) {
            return(&hours[i]);
        }
        if (hours[i].zone == 0 && any == NULL) {
            any=&hours[i];
        }
    }
    return(any);
}

/* The queue of requested polls ------------------------------------------- */

static CHAR *qhand;                     /* entered with POLL by the Sysop  */

static INT
readqueue(struct dbsnode *node,  /* systems out (MAXPOLLS) */
          INT *tries)            /* tries left out */
{
    CHAR path[DBS_QPATH], line[60], adr[40];
    FILE *f;
    INT n=0, t;
    CHAR hand;

    pollpath(path,"POLLS");
    if ((f=fopen(path,FOPRA)) == NULL) {
        return(0);
    }
    while (n < MAXPOLLS && fgets(line,sizeof(line),f) != NULL) {
        t=5;
        hand='\0';
        if (sscanf(line,"%39s %d %c",DBSBUF(adr),&t,DBSCHR(&hand)) >= 1
         && nodeaddress(adr,&node[n])) {
            tries[n]=t;
            qhand[n]=(CHAR)(hand == 'M');
            n++;
        }
    }
    fclose(f);
    return(n);
}

static VOID
writequeue(const struct dbsnode *node,  /* systems */
           const INT *tries,            /* tries left */
           INT n)                       /* how many */
{
    CHAR path[DBS_QPATH];
    FILE *f;
    INT i;

    pollpath(path,"POLLS");
    if (n == 0) {
        unlink(path);
        return;
    }
    if ((f=fopen(path,FOPWA)) == NULL) {
        return;
    }
    for (i=0 ; i < n ; i++) {
        fprintf(f,"%u:%u/%u.%u %d%s\n",node[i].zone,node[i].net,node[i].node,
              node[i].point,tries[i],qhand[i] ? " M" : "");
    }
    fclose(f);
}

static struct dbsnode *qnode;
static INT *qtries;

static INT
queued(const struct dbsnode *node,  /* the system */
       INT n)                       /* systems in the queue */
{
    INT i;

    for (i=0 ; i < n ; i++) {
        if (memcmp(&qnode[i],node,sizeof(*node)) == 0) {
            return(i);
        }
    }
    return(-1);
}

VOID
dbsPollByHand(const struct dbsnode *node) /* the POLL command              */
{
    INT n, i;

    addpoll(node,1);
    n=readqueue(qnode,qtries);
    if ((i=queued(node,n)) >= 0) {
        qhand[i]=1;
        writequeue(qnode,qtries,n);
    }
}

/*
 * dbsPollAt - the polls waiting, one by one
 */
GBOOL
dbsPollAt(INT i,                 /* place in the queue */
          struct dbsnode *node)  /* the system out */
{
    if (i >= readqueue(qnode,qtries)) {
        return(FALSE);
    }
    *node=qnode[i];
    return(TRUE);
}

VOID
addpoll(const struct dbsnode *node,  /* the system */
        INT tries)                   /* tries to make */
{
    INT n=readqueue(qnode,qtries), i=queued(node,n);

    if (i < 0) {
        if (n == MAXPOLLS) {
            writetolog("Poll queue is full","");
            return;
        }
        i=n++;
        qnode[i]=*node;
        qhand[i]=0;
    }
    qtries[i]=(tries > 0) ? tries : 5;
    writequeue(qnode,qtries,n);
    dbsCallSoon(node);
}

GBOOL
dbsPollQueued(const struct dbsnode *node)
{
    INT n=readqueue(qnode,qtries);

    return(queued(node,n) >= 0);
}

GBOOL
dbsPollRemove(const struct dbsnode *node)
{
    INT n=readqueue(qnode,qtries), i;

    if (node == NULL) {                 /* only what was entered by hand   */
        INT kept=0;

        for (i=0 ; i < n ; i++) {
            if (!qhand[i]) {
                qnode[kept]=qnode[i];
                qtries[kept]=qtries[i];
                qhand[kept++]=0;
            }
        }
        writequeue(qnode,qtries,kept);
        return(TRUE);
    }
    if ((i=queued(node,n)) < 0) {
        return(FALSE);
    }
    movmem(&qnode[i+1],&qnode[i],(n-i-1)*sizeof(*qnode));
    movmem(&qtries[i+1],&qtries[i],(n-i-1)*sizeof(*qtries));
    movmem(&qhand[i+1],&qhand[i],n-i-1);
    writequeue(qnode,qtries,n-1);
    return(TRUE);
}

INT
dbsPollQueueList(FILE *f,             /* list file */
                 const CHAR *format)  /* line format */
{
    INT n=readqueue(qnode,qtries), i, shown=0;
    CHAR adr[40];

    for (i=0 ; i < n ; i++) {
        if (!qhand[i]) {
            continue;
        }
        shown++;
        sprintf(adr,"%u:%u/%u.%u",qnode[i].zone,qnode[i].net,qnode[i].node,
              qnode[i].point);
        fprintf(f,format,shown,adr);
    }
    return(shown);
}

VOID
dbsPollActive(FILE *f, const CHAR *format) /* POLLADDR: address, tries  */
{
    INT n=readqueue(qnode,qtries), i;
    CHAR adr[40];

    for (i=0 ; i < n ; i++) {
        if (qhand[i]) {
            continue;
        }
        sprintf(adr,"%u:%u/%u.%u",qnode[i].zone,qnode[i].net,qnode[i].node,
              qnode[i].point);
        fprintf(f,format,adr,(INT)qtries[i]);
    }
}

/*
 * findpoll - the file of poll number n
 */
static GBOOL
findpoll(INT number,  /* poll number */
         CHAR *name)  /* its file name out */
{
    CHAR spec[DBS_QPATH];
    struct ffblk fb;

    sprintf(spec,"%.100s\\POLLS\\?%07d",outbound,number);
    if (!fnd1st(&fb,spec,0)) {
        return(FALSE);
    }
    stzcpy(name,fb.ff_name,GCMAXFNM);
    return(TRUE);
}

GBOOL
dbsPollFileAdd(const struct dbspollrec *p)
{
    CHAR path[DBS_QPATH], name[GCMAXFNM], whole[POLLSIZ];
    FILE *f;
    INT i, ok;

    for (i=0 ; i < 100 && findpoll(i,name) ; i++) {
    }
    if (i == 100) {
        return(FALSE);
    }
    sprintf(name,"%08d",i);
    pollpath(path,name);
    if ((f=fopen(path,FOPWB)) == NULL) {
        return(FALSE);
    }
    setmem(whole,POLLSIZ,0);
    memcpy(whole,p,sizeof(*p));
    ok=fwrite(whole,POLLSIZ,1,f) == 1;
    return(fclose(f) == 0 && ok);
}

GBOOL
dbsPollFileDelete(INT number)
{
    CHAR path[DBS_QPATH], name[GCMAXFNM];

    if (number < 0 || number > 99 || !findpoll(number,name)) {
        return(FALSE);
    }
    pollpath(path,name);
    return(unlink(path) == 0);
}

VOID
dbsPollFileList(FILE *f)
{
    CHAR path[DBS_QPATH], name[GCMAXFNM], adr[40];
    struct dbspollrec p;
    FILE *pf;
    INT i;

    fprintf(f,"\n%-6s %-18s %-9s %-9s %-9s %-5s %s\n","Poll #","Address",
          "SMTWTFS","Date","Time","Tries","Today");
    for (i=0 ; i < 100 ; i++) {
        if (!findpoll(i,name)) {
            continue;
        }
        pollpath(path,name);
        if ((pf=fopen(path,FOPRB)) == NULL) {
            continue;
        }
        if (fread(&p,sizeof(p),1,pf) == 1) {
            p.days[sizeof(p.days)-1]='\0';
            sprintf(adr,"%u:%u/%u.%u",p.zone,p.net,p.node,p.point);
            fprintf(f,"%-6d %-18s %-9s %-9s ",i,adr,p.days,
                  p.date == 0 ? "ALL" : ncdate(p.date));
            fprintf(f,"%-9s %-5u %s\n",nctime(p.time),p.tries,
                  name[0] == '1' ? "done" : name[0] == '2' ? "not today"
                                                  : "waiting");
        }
        fclose(pf);
    }
}

VOID
displayzones(FILE *f, const CHAR *format) /* ZONETEXT: six strings          */
{
    CHAR z[80], from[16], to[16], *field[4], *p;
    INT i, j;

    for (i=0 ; i < 10 ; i++) {          /* ZONEN01-10                     */
        stzcpy(z,dbsOpt(58+i),sizeof(z));
        for (j=0,p=z ; j < 4 ; j++) {   /* zone,name,address,User-ID      */
            field[j]=p;
            if ((p=strchr(p,',')) == NULL) {
                p=field[j]+strlen(field[j]);
            }
            else {
                *p++='\0';
            }
        }
        if (atoi(field[0]) == 0) {
            continue;
        }
        strcpy(from,"-");
        strcpy(to,"-");
        for (j=0 ; j < NHOURS ; j++) {
            if (hours[j].used && hours[j].zone == (USHORT)atoi(field[0])) {
                stzcpy(from,nctime((USHORT)hours[j].start),sizeof(from));
                stzcpy(to,nctime((USHORT)hours[j].end),sizeof(to));
                break;
            }
        }
        fprintf(f,format,field[0],field[1],field[2],from,to,field[3]);
    }
    fprintf(f,"\nOur addresses:\n");
    for (i=0 ; i < nouradr ; i++) {
        fprintf(f,"  %u:%u/%u.%u\n",ouradr[i].zone,ouradr[i].net,
              ouradr[i].node,ouradr[i].point);
    }
}

/* What the caller asks --------------------------------------------------- */


/*
 * dbsCallReason - 0, CALL_MAIL or CALL_POLL
 */
INT
dbsCallReason(const struct dbsnode *node,
              INT *limit)               /* attempts allowed, 0 no limit */
{
    const struct zmh *z;
    UINT start=0, end=0;
    INT n, flavor, max=0;

    n=readqueue(qnode,qtries);
    if (queued(node,n) >= 0) {
        *limit=0;                       /* the queue counts its own tries  */
        return(CALL_POLL);
    }
    if (!mailwaiting(node)) {
        return(0);
    }
    flavor=dbsRouteFlavor(node,&start,&end,&max);
    if (flavor == 0) {
        flavor=defflv;
    }
    z=mailhour(node->zone);
    if (!validtime(flavor,now(),start,end,z != NULL,
                 z == NULL ? 0 : z->start,z == NULL ? 0 : z->end)) {
        return(0);
    }
    *limit=(flavor == FLV_SPECIAL) ? max : 0;
    return(CALL_MAIL);
}

VOID
dbsCallResult(const struct dbsnode *node,  /* the system */
              GBOOL good)                  /* TRUE if the call went well */
{
    INT n=readqueue(qnode,qtries), i=queued(node,n);

    if (i < 0) {
        return;
    }
    if (good || --qtries[i] <= 0) {
        if (!good) {
            writetolog("Poll given up","too many tries");
        }
        movmem(&qnode[i+1],&qnode[i],(n-i-1)*sizeof(*qnode));
        movmem(&qtries[i+1],&qtries[i],(n-i-1)*sizeof(*qtries));
        movmem(&qhand[i+1],&qhand[i],n-i-1);
        n--;
    }
    writequeue(qnode,qtries,n);
}

/* Scheduled polls -------------------------------------------------------- */

static VOID
mark(const CHAR *name,  /* poll file */
     CHAR state)        /* new state letter */
{
    CHAR from[DBS_QPATH], to[DBS_QPATH], other[GCMAXFNM];

    stzcpy(other,name,GCMAXFNM);
    other[0]=state;
    pollpath(from,name);
    pollpath(to,other);
    rename(from,to);
}

static VOID
newday(VOID)                            /* set the day's marks back        */
{
    CHAR path[DBS_QPATH], spec[DBS_QPATH];
    struct ffblk fb;
    USHORT was=0, day=today();
    FILE *f;
    INT state;

    pollpath(path,"MAINTIME");
    if ((f=fopen(path,FOPRB)) != NULL) {
        fread(&was,sizeof(was),1,f);
        fclose(f);
    }
    if (was == day) {
        return;
    }
    writetolog("DBSMail","Midnight Internal Cleanup.");
    for (state='1' ; state <= '2' ; state++) {
        sprintf(spec,"%.100s\\POLLS\\%c???????",outbound,state);
        while (fnd1st(&fb,spec,0)) {
            mark(fb.ff_name,'0');
            pollpath(path,fb.ff_name);
            if (exists(path)) {         /* could not be renamed            */
                break;
            }
        }
    }
    pollpath(path,"MAINTIME");
    if ((f=fopen(path,FOPWB)) != NULL) {
        fwrite(&day,sizeof(day),1,f);
        fclose(f);
    }
}

static VOID
scheduled(VOID)                         /* queue the polls now due         */
{
    CHAR path[DBS_QPATH], spec[DBS_QPATH];
    struct dbspollrec p;
    struct dbsnode node;
    struct ffblk fb;
    CHAR line[60];
    GBOOL found;
    FILE *f;
    INT due, got;

    sprintf(spec,"%.100s\\POLLS\\0???????",outbound);
    for (found=fnd1st(&fb,spec,0) ; found ; found=fndnxt(&fb)) {
        pollpath(path,fb.ff_name);
        if ((f=fopen(path,FOPRB)) == NULL) {
            continue;
        }
        got=fread(&p,sizeof(p),1,f);
        fclose(f);
        if (got != 1) {
            continue;
        }
        p.days[sizeof(p.days)-1]='\0';
        if ((due=dbsPollDue(&p,now(),today())) < 0) {
            mark(fb.ff_name,'2');
        }
        else if (due > 0) {
            mark(fb.ff_name,'1');
            node.zone=p.zone;
            node.net=p.net;
            node.node=p.node;
            node.point=p.point;
            addpoll(&node,p.tries);
            sprintf(line,"%u:%u/%u.%u",p.zone,p.net,p.node,p.point);
            writetolog("Scheduled poll",line);
            if (!dbsCanCall(&node)) {
                writetolog("No way to call",line);
            }
        }
    }
}

static VOID
timedpoll(VOID)
{
    newday();
    scheduled();
    rtkick(30,timedpoll);
}

VOID
dbsPollReload(VOID)                     /* mail types and mail hours       */
{
    const CHAR *s;
    CHAR *p;
    INT i;

    s=dbsOpt(DEFFLV);
    defflv=sameas((CHAR *)s,"CRASH") ? FLV_CRASH
          : sameas((CHAR *)s,"NORMAL") ? FLV_NORMAL : FLV_HOLD;
    autopoll=atoi(dbsOpt(AUTOPOLL));
    setmem(hours,NHOURS*sizeof(struct zmh),0);
    for (i=0 ; i < NHOURS ; i++) {
        s=dbsOpt(NODENO01+4*i);
        if (*s == '\0' || sameas((CHAR *)s,"NONE")) {
            continue;
        }
        p=strrchr(s,',');
        hours[i].zone=(p == NULL) ? 0 : (UINT)atoi(p+1);
        hours[i].start=dctime((CHAR *)dbsOpt(STRTHR01+4*i));
        hours[i].end=dctime((CHAR *)dbsOpt(ENDHR01+4*i));
        hours[i].used=(hours[i].start != 0xFFFFU && hours[i].end != 0xFFFFU);
    }
}

VOID
dbsPollInit(VOID)
{
    CHAR path[DBS_QPATH];

    hours=(struct zmh *)alczer(NHOURS*sizeof(struct zmh));
    qnode=(struct dbsnode *)alczer(MAXPOLLS*sizeof(struct dbsnode));
    qtries=(INT *)alczer(MAXPOLLS*sizeof(INT));
    qhand=(CHAR *)alczer(MAXPOLLS);
    dbsPollReload();
    sprintf(path,"%.100s\\POLLS",outbound);
    mkdir(path);
    rtkick(30,timedpoll);
}

/*--- daily upkeep, once done by DBSM.BAT and DBSMAILM.EXE ----------------*/

/* DBSMail - FidoNet mailer / tosser for Worldgroup
   (C) Copyright DachshBoard Software
   DBSKEEP.C - daily upkeep, once done by DBSM.BAT and DBSMAILM.EXE
   In the nightly auto-cleanup: the log is renumbered (.LO1 to .LO5, older ones deleted),
   the user alias file DBSMAILM.DAT is rebuilt from the user accounts
   and the allow database from the allow lists.  A user's alias record is
   also refreshed at each logon, so a new account works at once.
*/

#define ALIASLEN  120
#define ALIASWID   30                   /* four fields: user-id and name in */
#define LOGS        5                   /* capitals (keys), then as typed  */

static DFAFILE *aliasf;

static VOID
alias(const CHAR *uid, const CHAR *name) /* add or replace one user         */
{
    CHAR rec[ALIASLEN], old[ALIASLEN], key[ALIASWID];

    setmem(rec,ALIASLEN,0);
    stzcpy(rec,uid,ALIASWID);
    strupr(rec);
    stzcpy(rec+ALIASWID,name,ALIASWID);
    strupr(rec+ALIASWID);
    stzcpy(rec+2*ALIASWID,uid,ALIASWID);
    stzcpy(rec+3*ALIASWID,name,ALIASWID);
    setmem(key,ALIASWID,0);
    strcpy(key,rec);
    dfaSetBlk(aliasf);
    if (dfaAcqEQ(old,key,0)) {
        if (memcmp(old,rec,ALIASLEN) != 0) {
            dfaDelete();
            dfaInsertDup(rec);
        }
    }
    else {
        dfaInsertDup(rec);
    }
    dfaRstBlk();
}

INT
dbsAliasBuild(VOID)                     /* from every account              */
{
    static struct usracc acc;
    CHAR rec[ALIASLEN], uid[UIDSIZ];
    INT n=0;

    dfaSetBlk(aliasf);                  /* deleted accounts go too         */
    while (dfaAcqLO(rec,0)) {
        dfaDelete();
    }
    dfaRstBlk();
    uid[0]='\0';
    for ( ; ; ) {
        dfaSetBlk(accbb);
        if (!(uid[0] == '\0' ? dfaAcqLO(&acc,0) : dfaAcqGT(&acc,uid,0))) {
            dfaRstBlk();
            break;
        }
        dfaRstBlk();
        stzcpy(uid,acc.userid,UIDSIZ);
        alias(acc.userid,acc.usrnam);
        n++;
    }
    setmem(&acc,sizeof(acc),0);         /* it held a password              */
    return(n);
}

static VOID
renumber(VOID)                          /* .LOG to .LO1 and so on          */
{
    CHAR from[SETVSZ], to[SETVSZ];
    INT i, end;

    stzcpy(to,dbsLogName(),SETVSZ);
    if ((end=strlen(to)-1) < 1) {
        return;
    }
    to[end]='0'+LOGS;
    unlink(to);
    for (i=LOGS-1 ; i >= 0 ; i--) {
        strcpy(from,to);
        from[end]=(CHAR)('0'+i);
        if (i == 0) {
            stzcpy(from,dbsLogName(),SETVSZ);
        }
        to[end]=(CHAR)('0'+i+1);
        rename(from,to);
        strcpy(to,from);
    }
}

VOID
midnight_clean(VOID)
{
    CHAR what[40];

    renumber();
    sprintf(what,"%d",dbsAliasBuild());
    writetolog("Alias file rebuilt, users",what);
    dbsAllowBuild();
}

static VOID
startup(VOID)
{
    dbsAliasBuild();
}

GBOOL
dbsLogon(VOID)                          /* module logon routine            */
{
    alias(usaptr->userid,usaptr->usrnam);
    return(dbsmailhello());
}

VOID
dbsKeepInit(VOID)
{
    aliasf=dfaOpen("DBSMAILM.DAT",ALIASLEN,NULL);
    rtkick(5,startup);                  /* once the accounts are open      */
}

/*--- file requests in both directions, and hatching ----------------------*/

/* DBSMail - FidoNet mailer / tosser for Worldgroup
   (C) Copyright DachshBoard Software
   DBSFILE.C - file requests in both directions, and hatching
   Served folders are set online (once DBSFREQ.CTL).  To request files,
   e-mail "FREQ@address" with one "NAME [!password]" per line.  To hatch a
   file, e-mail "HATCH" with the file attached and one address per line.
*/

#define FREQKEY      9                  /* option number in the .MSG       */
#define MAXFOLDERS  32

static GBOOL
filefold(INT i, CHAR *value)            /* served folder i, if set         */
{
    CHAR name[8];

    sprintf(name,"FRQ%02d",i);
    return(dbsSetGet(name,value));
}

GBOOL
dbsFolderSet(const CHAR *path,  /* folder */
             const CHAR *pw,    /* password, or "" */
             GBOOL add)         /* TRUE to add, FALSE to remove */
{
    CHAR name[8], value[SETVSZ], entry[SETVSZ], *p;
    INT i, spare=-1;

    if (strlen(path)+strlen(pw)+2 > SETVSZ) {
        return(FALSE);
    }
    for (i=0 ; i < MAXFOLDERS ; i++) {
        if (!filefold(i,value)) {
            if (spare < 0) {
                spare=i;
            }
            continue;
        }
        if ((p=strchr(value,' ')) != NULL) {
            *p='\0';
        }
        if (sameas(value,(CHAR *)path)) {
            spare=i;
            break;
        }
    }
    if (spare < 0 || (!add && i == MAXFOLDERS)) {
        return(FALSE);
    }
    sprintf(name,"FRQ%02d",spare);
    sprintf(entry,*pw == '\0' ? "%s" : "%s %s",path,pw);
    return(dbsSetPut(name,add ? entry : NULL));
}

VOID
dbsFolderList(FILE *f)
{
    CHAR value[SETVSZ];
    INT i, n=0;

    fprintf(f,CLRTXT "\nFolders open to file requests (and password, if any):\n");
    for (i=0 ; i < MAXFOLDERS ; i++) {
        if (filefold(i,value)) {
            fprintf(f,CLRSET "  %s\n",value);
            n++;
        }
    }
    if (n == 0) {
        fprintf(f,CLRWRN "  none: requests are refused\n");
    }
}

/*
 * dbsRequest - files added to the send list
 */
INT
dbsRequest(const CHAR *req,   /* .REQ file */
           const CHAR *list,  /* send list it adds to */
           const CHAR *who)   /* who asked, for the log */
{
    CHAR line[100], name[REQNAME], pw[REQPW], value[SETVSZ], path[DBS_QPATH];
    FILE *in, *f, *out;
    INT i, n=0;

    if ((in=fopen(req,FOPRA)) == NULL) {
        return(0);
    }
    while (n < DBS_QMAX && fgets(line,sizeof(line),in) != NULL) {
        if (!dbsReqParse(line,name,pw)) {
            continue;
        }
        strupr(name);
        dbsTrace(1,0x0400,"File asked for",name); /* never the password  */
        for (i=0 ; i < MAXFOLDERS ; i++) {
            if (filefold(i,value)
             && dbsReqPath(value,name,pw,path,sizeof(path))
             && (f=fopen(path,FOPRB)) != NULL) {
                fclose(f);
                break;
            }
        }
        if (i < MAXFOLDERS && (out=fopen(list,FOPAA)) != NULL) {
            fprintf(out,"K%s AS %s\n",path,name);
            fclose(out);
            n++;
            sprintf(path,"%.20s from %.40s",name,who);
            writetolog("File request granted",path);
            dbsTrace(1,0x0080,"FREQ queued",name);
        }
        else {
            sprintf(path,"%.20s from %.40s",name,who);
            writetolog("File request refused",path);
        }
    }
    fclose(in);
    unlink(req);
    return(n);
}

static GBOOL
copyold(const CHAR *from, const CHAR *to)
{
    static CHAR buf[2048];
    FILE *in, *out;
    size_t n;
    GBOOL ok=TRUE;

    if ((in=fopen(from,FOPRB)) == NULL) {
        return(FALSE);
    }
    if ((out=fopen(to,FOPWB)) == NULL) {
        fclose(in);
        return(FALSE);
    }
    while ((n=fread(buf,1,sizeof(buf),in)) > 0) {
        if (fwrite(buf,1,n,out) != n) {
            ok=FALSE;
            break;
        }
    }
    fclose(in);
    if (fclose(out) != 0 || !ok) {
        unlink(to);
        return(FALSE);
    }
    return(TRUE);
}

static const CHAR *
nextline(const CHAR *p,  /* text */
         CHAR *line,     /* next line out */
         INT size)       /* room in it */
{
    INT n=0;

    while (*p == '\r' || *p == '\n') {
        p++;
    }
    for ( ; *p != '\0' && *p != '\r' && *p != '\n' ; p++) {
        if (n < size-1) {
            line[n++]=*p;
        }
    }
    line[n]='\0';
    return(p);
}

static GBOOL
append(const struct dbsnode *node,const CHAR *entry) /* to a node's list  */
{
    CHAR name[DBS_PKTNAMSIZ], path[DBS_QPATH];
    FILE *f;

    mailname2(node,name);
    sprintf(path,"%.100s\\%s",outbound,name);
    if ((f=fopen(path,FOPAA)) == NULL) {
        return(FALSE);
    }
    fprintf(f,"%s\n",entry);
    return(fclose(f) == 0);
}


/*
 * dbsSendRequest - e-mail to FREQ@address
 */
GBOOL
dbsSendRequest(const CHAR *uid,           /* User-ID asking */
               const struct dbsnode *to,  /* system asked */
               const CHAR *text)          /* the file names */
{
    CHAR line[100], name[REQNAME], pw[REQPW], path[DBS_QPATH], entry[200];
    const CHAR *key=dbsOpt(FREQKEY);
    FILE *f;
    INT n=0;
    GBOOL queued;

    if (*key != '\0' && uidkey((CHAR *)uid,(CHAR *)key) != 1) {
        writetolog("File request refused, no key",uid);
        return(FALSE);
    }
    sprintf(path,"%.100s\\%04X%04X.REQ",outbound,to->net,to->node);
    queued=(f=fopen(path,FOPRB)) != NULL;
    if (queued) {
        fclose(f);
    }
    if ((f=fopen(path,FOPAA)) == NULL) {
        writetolog("Could not write a file request",path);
        return(FALSE);
    }
    while (*text != '\0') {
        text=nextline(text,line,sizeof(line));
        if (dbsReqParse(line,name,pw)) {
            fprintf(f,*pw == '\0' ? "%s\n" : "%s !%s\n",name,pw);
            n++;
        }
    }
    fclose(f);
    if (n == 0) {
        if (!queued) {
            unlink(path);
        }
        return(FALSE);
    }
    if (!queued) {
        sprintf(entry,"D%s AS %04X%04X.REQ",path,to->net,to->node);
        if (!append(to,entry)) {
            return(FALSE);
        }
    }
    addpoll(to,1);                      /* call for it, where we can       */
    sprintf(line,"%u:%u/%u.%u",to->zone,to->net,to->node,to->point);
    writetolog("Sent a file request to",line);
    return(TRUE);
}


/*
 * dbsHatch - systems the file was queued for
 */
INT
dbsHatch(const CHAR *uid,      /* User-ID hatching */
         const CHAR *text,     /* TIC description */
         const CHAR *file,     /* file to send */
         const CHAR *attname)  /* name it is sent as */
{
    CHAR line[60], copy[DBS_QPATH], entry[200];
    struct dbsnode node;
    INT n=0;

    if (uidkey((CHAR *)uid,"HATCH") != 1 && uidkey((CHAR *)uid,"SYSOP") != 1) {
        writetolog("Hatch refused, no key",uid);
        return(0);
    }
    sprintf(copy,"%.100s\\HATCH",outbound);
    mkdir(copy);
    while (*text != '\0') {
        text=nextline(text,line,sizeof(line));
        if (!nodeaddress(line,&node)) {
            continue;
        }
        sprintf(copy,"%.100s\\HATCH\\%08lX.HAT",outbound,dbsSerial());
        sprintf(entry,"D%s AS %.12s",copy,attname);
        if (copyold(file,copy) && append(&node,entry)) {
            n++;
            sprintf(entry,"%.12s to %.40s",attname,line);
            writetolog("Hatched",entry);
        }
    }
    return(n);
}

VOID
dbsMsgScan(VOID)                        /* post *.MSG from the set folder  */
{
    static UCHAR h[MSGHDR];
    static CHAR body[0x4000];
    static struct dbsstored m;
    static struct ffblk fb;
    CHAR set[SETVSZ], dir[80], path[DBS_QPATH], bad[DBS_QPATH];
    CHAR *p, *q;
    UINT zone=0;
    GBOOL more, ok;
    size_t n;
    INT done=0;
    FILE *f;

    if (!dbsSetGet("MSGDIR",
                                           set) || sscanf(set,"%79s %u",
                                           DBSBUF(dir),&zone) < 1) {
        return;
    }
    sprintf(path,"%.78s\\*.MSG",dir);
    for (more=fnd1st(&fb,path,0) ; more && done < 10 ; more=fndnxt(&fb)) {
        sprintf(path,"%.78s\\%.12s",dir,fb.ff_name);
        if ((f=fopen(path,FOPRB)) == NULL) {
            continue;
        }
        ok=fread(h,1,MSGHDR,f) == MSGHDR;
        n=fread(body,1,sizeof(body)-1,f);
        ok=ok && feof(f);
        fclose(f);
        body[n]='\0';
        for (p=q=body ; *p != '\0' ; p++) {
            if (*p != '\n') {
                *q++=*p;
            }
        }
        *q='\0';
        dbsStoredHeader(h,zone == 0 ? ouradr[0].zone : zone,&m);
        done++;
        if (ok && dbsPostStored(&m,body)) {
            unlink(path);
            writetolog("Queued netmail from",fb.ff_name);
        }
        else {
            stzcpy(bad,path,sizeof(bad));
            DBSSTRCPY(bad+strlen(bad)-3,4,"BAD");
            unlink(bad);
            rename(path,bad);
            writetolog("Could not use, renamed .BAD",fb.ff_name);
        }
    }
}

/*
 * exportnetmail - the MHS gateway's drop folder
 */
VOID
exportnetmail(VOID)
{
    static CHAR text[0x3000];
    static struct dbsmhs m;
    static struct ffblk fb;
    CHAR dir[80], bad[80], path[DBS_QPATH], to[DBS_QPATH], att[DBS_QPATH];
    CHAR *p;
    GBOOL more, ok;
    size_t n;
    INT done=0;
    FILE *f;

    stzcpy(dir,dbsOpt(34),sizeof(dir)); /* MHSOUT                          */
    if (dir[0] == '\0') {
        return;
    }
    sprintf(path,"%.78s\\*.",dir);
    for (more=fnd1st(&fb,path,0) ; more && done < 10 ; more=fndnxt(&fb)) {
        sprintf(path,"%.78s\\%.12s",dir,fb.ff_name);
        if ((f=fopen(path,FOPRB)) == NULL) {
            continue;
        }
        n=fread(text,1,sizeof(text)-1,f);
        ok=(GBOOL)feof(f);
        fclose(f);
        text[n]='\0';
        done++;
        att[0]='\0';
        if (ok && readmhs(text,&m)) {
            if (m.attach[0] != '\0') {
                sprintf(att,"%.78s\\%.12s",dir,m.attach);
            }
            dbsTrace(1,0x0001,"MHSOUT read",fb.ff_name);
            ok=makepktfrommhs(&m,att);
        }
        else {
            ok=FALSE;
        }
        if (ok) {
            unlink(path);
            writetolog("MHS message sent on",fb.ff_name);
        }
        else {
            stzcpy(bad,dbsOpt(35),sizeof(bad)); /* TSHCAN         */
            mkdir(bad);
            sprintf(to,"%.78s\\%.12s",bad,fb.ff_name);
            unlink(to);
            if (bad[0] == '\0' || rename(path,to) != 0) {
                stzcpy(bad,dir,sizeof(bad)-8); /* beside MHSOUT  */
                if ((p=strrchr(bad,'\\')) != NULL) {
                    *p='\0';
                }
                strcat(bad,"\\BADMHS");
                mkdir(bad);
                sprintf(to,"%.78s\\%.12s",bad,fb.ff_name);
                unlink(to);
                rename(path,to);
            }
            writetolog("Could not use, moved to BADMHS",fb.ff_name);
        }
    }
}

VOID
dbsFileInit(VOID)                       /* take in an old DBSFREQ.CTL      */
{
    CHAR line[160], path[80], pw[REQPW];
    FILE *f;

    if ((f=fopen("DBSFREQ.CTL",FOPRA)) == NULL) {
        return;
    }
    while (fgets(line,sizeof(line),f) != NULL) {
        pw[0]='\0';
        if (line[0] != ';' && sscanf(line,"%79s %19s",
                                     DBSBUF(path),DBSBUF(pw)) >= 1) {
            dbsFolderSet(path,pw,TRUE);
        }
    }
    fclose(f);
    unlink("DBSFREQ.OLD");
    rename("DBSFREQ.CTL","DBSFREQ.OLD");
}

/*--- settings made online, kept in DBSSET.DAT ----------------------------*/

/* DBSMail - FidoNet mailer / tosser for Worldgroup
   (C) Copyright DachshBoard Software
   DBSSET.C - settings made online, kept in DBSSET.DAT
   An option set online overrides the one of the same name in
   DBSMAIL.MSG; "SET name DEFAULT" goes back to the .MSG value.  The
   calling settings (once DBSCALL.CFG) live here too.
*/

#define T_STR       'S'                 /* text, up to max characters      */
#define T_KEY       'K'                 /* key name                        */
#define T_NUM       'N'
#define T_HEX       'H'
#define T_FLV       'E'                 /* HOLD, CRASH or NORMAL           */
#define T_AKA       'A'                 /* zone,network,address or NONE    */
#define T_ADR       'B'                 /* address or NONE                 */
#define T_TIM       'T'                 /* hh:mm                           */
#define T_YN        'Y'

struct opt {
    const CHAR *name;
    INT num;                            /* option number in the .MSG       */
    INT count, step, digits;            /* numbered families               */
    CHAR type;
    CHAR live;                          /* applies without a restart       */
    LONG min, max;
};

static const struct opt opts[]={
    {"DBSKEY",    2, 1,0,0, T_KEY,0, 0,15},
    {"DBSCHG",    3, 1,0,0, T_NUM,0, -32767L,32767L},
    {"DBSATKY",   4, 1,0,0, T_KEY,0, 0,15},
    {"DBSATCH",   5, 1,0,0, T_NUM,0, -32767L,32767L},
    {"DBSPKCH",   6, 1,0,0, T_NUM,0, -32767L,32767L},
    {"DBSRRKY",   7, 1,0,0, T_KEY,0, 0,15},
    {"FREQKEY",   9, 1,0,0, T_KEY,1, 0,15},
    {"KICKOFF",  37, 1,0,0, T_NUM,1, 1,3000},
    {"MAXTIMER", 38, 1,0,0, T_NUM,1, 1,950},
    {"NONTIMER", 39, 1,0,0, T_NUM,1, 1,950},
    {"FLAGS",    46, 1,0,0, T_STR,1, 0,20},
    {"HIBAUD",   47, 1,0,0, T_NUM,1, 0,2000000000L},
    {"CHAR4SNC",141, 1,0,0, T_NUM,1, 0,255},
    {"SENCING", 144, 1,0,0, T_STR,1, 0,38},
    {"PREDIAL",  27, 1,0,0, T_STR,1, 0,19},
    {"POSTDIAL", 28, 1,0,0, T_STR,1, 0,19},
    {"AUTOCR",   29, 1,0,0, T_NUM,1, 0,3600},
    {"STRTCHN",  40, 1,0,0, T_HEX,1, 0,255},
    {"ENDCHN",   41, 1,0,0, T_HEX,1, 0,255},
    {"ALLOWNFD", 17, 1,0,0, T_YN, 1, 0,3},
    {"NONFIDO",  18, 1,0,0, T_ADR,1, 0,28},
    {"TSHCAN",   35, 1,0,0, T_STR,1, 0,36},
    {"MHSOUT",   34, 1,0,0, T_STR,1, 0,36},
    {"SHWLOG",   16, 1,0,0, T_YN, 1, 0,3},
    {"LOGMSGOK", 19, 1,0,0, T_KEY,1, 0,15},
    {"NOCALLCN", 42, 1,0,0, T_HEX,1, 0,255},
    {"NOHSTIME", 43, 1,0,0, T_TIM,1, 0,8},
    {"NOHETIME", 44, 1,0,0, T_TIM,1, 0,8},
    {"NOHUMALW", 45, 1,0,0, T_KEY,1, 0,15},
    {"DBSRRCH",   8, 1,0,0, T_NUM,0, -32767L,32767L},
    {"DBSPFX",   11, 1,0,0, T_STR,0, 1,3},
    {"DBSNAM",   12, 1,0,0, T_STR,0, 1,15},
    {"DBSDSC",   13, 1,0,0, T_STR,0, 0,36},
    {"DBSXMP",   14, 1,0,0, T_STR,0, 0,39},
    {"LOGLVL",   20, 1,0,0, T_NUM,1, 0,32767L},
    {"LOGLVL2",  21, 1,0,0, T_NUM,1, 0,32767L},
    {"LOGFILE",  22, 1,0,0, T_STR,1, 1,45},
    {"MAXMCOLS", 23, 1,0,0, T_NUM,1, 0,32767L},
    {"DEFFLV",   24, 1,0,0, T_FLV,1, 0,0},
    {"AUTOPOLL", 25, 1,0,0, T_NUM,1, 300,30000L},
    {"DUPENUMB", 26, 1,0,0, T_NUM,1, 1,30000L},
    {"OUTPKTS",  30, 1,0,0, T_STR,0, 1,39},
    {"OUTBND",   31, 1,0,0, T_STR,0, 1,39},
    {"INBND",    32, 1,0,0, T_STR,0, 1,39},
    {"ALLOW",    48,10,1,2, T_STR,1, 1,35},
    {"ORIGIN",   36, 1,0,0, T_STR,1, 0,47},
    {"TEARLINE",263, 1,0,0, T_STR,1, 0,75},
    {"ZONEN",    58,10,1,2, T_AKA,1, 0,38},
    {"HIDEAKA",  68, 3,1,1, T_ADR,1, 0,20},
    {"NODENO",   71,10,4,2, T_STR,0, 1,40},
    {"NODEDF",   72,10,4,2, T_STR,0, 1,41},
    {"STRTHR",   73,10,4,2, T_TIM,1, 0,5},
    {"ENDHR",    74,10,4,2, T_TIM,1, 0,5},
    {"MAILSG",  111,15,2,2, T_HEX,0, 0,255},
    {"MAILSN",  112,15,2,2, T_NUM,0, 0,255}
};

#define NOPTS ((INT)(sizeof(opts)/sizeof(opts[0])))

struct setrec {
    CHAR name[SETNSZ];
    CHAR value[SETVSZ];
};

static DFAFILE *setbb;

GBOOL
dbsSetGet(const CHAR *name, CHAR *value) /* value holds SETVSZ              */
{
    static struct setrec r;
    static CHAR key[SETNSZ];
    GBOOL found;

    setmem(key,SETNSZ,0);
    stzcpy(key,name,SETNSZ);
    dfaSetBlk(setbb);
    if ((found=dfaAcqEQ(&r,key,0)) != 0 && value != NULL) {
        r.value[SETVSZ-1]='\0';
        DBSSTRCPY(value,SETVSZ,r.value);
    }
    dfaRstBlk();
    return(found);
}

GBOOL
dbsSetPut(const CHAR *name, const CHAR *value) /* NULL removes              */
{
    static struct setrec r;
    static CHAR key[SETNSZ];
    GBOOL found, ok;

    setmem(key,SETNSZ,0);
    stzcpy(key,name,SETNSZ);
    dfaSetBlk(setbb);
    found=dfaAcqEQ(&r,key,0);
    if (value == NULL) {
        if (found) {
            dfaDelete();
        }
        ok=found;
    }
    else {
        setmem(&r,sizeof(r),0);
        strcpy(r.name,key);
        stzcpy(r.value,value,SETVSZ);
        if (found) {
            ok=dfaUpdateDup(&r);
        }
        else {
            ok=dfaInsertDup(&r);
        }
    }
    dfaRstBlk();
    return(ok);
}


/*
 * dbsSetNext - next one after name, with the
 */
GBOOL
dbsSetNext(const CHAR *start,  /* first name when name is "" */
           CHAR *name,         /* name before, then the next out */
           CHAR *value)        /* its value out */
{
    static struct setrec r;
    static CHAR key[SETNSZ];
    GBOOL found;

    setmem(key,SETNSZ,0);
    stzcpy(key,*name == '\0' ? start : name,SETNSZ);
    dfaSetBlk(setbb);
    found=dfaAcqGT(&r,key,0);
    dfaRstBlk();
    if (!found || strncmp(r.name,start,strlen(start)) != 0) {
        return(FALSE);
    }
    r.name[SETNSZ-1]=r.value[SETVSZ-1]='\0';
    DBSSTRCPY(name,SETNSZ,r.name);
    DBSSTRCPY(value,SETVSZ,r.value);
    return(TRUE);
}

static const struct opt *
byname(const CHAR *name,INT *num)       /* "ZONEN03" and the like          */
{
    CHAR full[16];
    INT i, j;

    for (i=0 ; i < NOPTS ; i++) {
        for (j=0 ; j < opts[i].count ; j++) {
            if (opts[i].digits == 0) {
                strcpy(full,opts[i].name);
            }
            else {
                sprintf(full,opts[i].digits == 2 ? "%s%02d" : "%s%d",
                      opts[i].name,j+1);
            }
            if (sameas(full,(CHAR *)name)) {
                *num=opts[i].num+j*opts[i].step;
                return(&opts[i]);
            }
        }
    }
    return(NULL);
}

static const struct opt *
bynumber(INT num,     /* MSG option number */
         CHAR *name)  /* setting name out */
{
    INT i, j;

    for (i=0 ; i < NOPTS ; i++) {
        for (j=0 ; j < opts[i].count ; j++) {
            if (num == opts[i].num+j*opts[i].step) {
                if (opts[i].digits == 0) {
                    DBSCOPY(name,opts[i].name);
                }
                else {
                    dbsputf(name,opts[i].digits == 2 ? "%s%02d" : "%s%d",
                          opts[i].name,j+1);
                }
                return(&opts[i]);
            }
        }
    }
    return(NULL);
}

static VOID
msgvalue(const struct opt *o, INT num, CHAR *value) /* as the .MSG has it   */
{
    setmbk(dbsmb);
    switch (o->type) {
    case T_NUM:
        dbsputf(value,"%ld",lngopt(num,o->min,o->max));
        break;
    case T_YN:
        DBSCOPY(value,ynopt(num) ? "YES" : "NO");
        break;
    case T_HEX:
        dbsputf(value,"%X",hexopt(num,(USHORT)o->min,(USHORT)o->max));
        break;
    case T_FLV:
        switch (tokopt(num,"HOLD","CRASH","NORMAL",NULL)) {
        case 2:  DBSCOPY(value,"CRASH");   break;
        case 3:  DBSCOPY(value,"NORMAL");  break;
        default: DBSCOPY(value,"HOLD");    break;
        }
        break;
    default:
        stzcpy(value,getmsg(num),SETVSZ);
        break;
    }
    rstmbk();
}

/*
 * dbsOpt - the value in force
 */
const CHAR *
dbsOpt(INT num)
{
    static CHAR ring[4][SETVSZ];
    static INT at;
    const struct opt *o;
    CHAR name[16], *value;

    value=ring[at=(at+1)&3];
    value[0]='\0';
    if ((o=bynumber(num,name)) == NULL) {
        setmbk(dbsmb);
        stzcpy(value,getmsg(num),SETVSZ);
        rstmbk();
    }
    else if (!dbsSetGet(name,value)) {
        msgvalue(o,num,value);
    }
    return(value);
}

static GBOOL
all(const CHAR *s, const CHAR *of)      /* WG2 has no strspn()             */
{
    while (*s != '\0' && strchr(of,*s) != NULL) {
        s++;
    }
    return(*s == '\0');
}

static GBOOL
valid(const struct opt *o,  /* the setting */
      CHAR *v)              /* value, tidied in place */
{
    struct dbsaka aka;
    CHAR *p;
    LONG n;

    switch (o->type) {
    case T_NUM:
        p=v+(*v == '-');
        if (*p == '\0' || strlen(p) > 9
         || !all(p,"0123456789")) {
            return(FALSE);
        }
        n=atol(v);
        return(n >= o->min && n <= o->max);
    case T_HEX:
        return(*v != '\0' && strlen(v) <= 2
           && all(v,"0123456789abcdefABCDEF"));
    case T_FLV:
        strupr(v);
        return(sameas(v,"HOLD") || sameas(v,"CRASH") || sameas(v,"NORMAL"));
    case T_AKA:
        return(sameas(v,"NONE") || dbsParseAka(v,1,&aka));
    case T_ADR:
        return(sameas(v,"NONE") || dbsParseAka(v,0,&aka));
    case T_TIM:
        return(dctime(v) != 0xFFFFU);
    case T_YN:
        strupr(v);
        return(sameas(v,"YES") || sameas(v,"NO"));
    case T_KEY:
        return(strlen(v) <= (UINT)o->max && strchr(v,' ') == NULL);
    }
    return((LONG)strlen(v) >= o->min && (LONG)strlen(v) <= o->max);
}

/* 0 no such option, 1 bad value, 2 applied now, 3 at the next restart     */
INT
dbsOptSet(const CHAR *name,  /* setting name */
          CHAR *value)       /* new value, tidied in place */
{
    const struct opt *o;
    CHAR full[16];
    INT num;

    if ((o=byname(name,&num)) == NULL) {
        return(0);
    }
    bynumber(num,full);
    if (sameas(value,"DEFAULT")) {
        dbsSetPut(full,NULL);
    }
    else {
        if (sameas(value,"BLANK")) {
            *value='\0';
        }
        if (!valid(o,value) || !dbsSetPut(full,value)) {
            return(1);
        }
    }
    return(o->live ? 2 : 3);
}

/*
 * dbsOptValue - a setting's value in force, by name; FALSE if no such one
 */
GBOOL
dbsOptValue(const CHAR *name,           /* e.g. "ORIGIN" or "HIDEAKA2"     */
            CHAR *value)                /* gets the value, SETVSZ          */
{
    const struct opt *o;
    INT num;

    *value='\0';
    if ((o=byname(name,&num)) == NULL) {
        return(FALSE);
    }
    if (!dbsSetGet(name,value)) {
        msgvalue(o,num,value);
    }
    return(TRUE);
}

/*
 * dbsOptCheck - would SET take this value?  As dbsOptSet, nothing kept
 */
INT
dbsOptCheck(const CHAR *name,           /* the setting                     */
            CHAR *value)                /* may be put in capitals          */
{
    const struct opt *o;
    INT num;

    if ((o=byname(name,&num)) == NULL) {
        return(0);
    }
    if (sameas(value,"DEFAULT") || sameas(value,"BLANK")) {
        return(o->live ? 2 : 3);
    }
    return(!valid(o,value) ? 1 : o->live ? 2 : 3);
}

VOID
dbsOptList(FILE *f, const CHAR *start)  /* names, values, which are online */
{
    CHAR name[16], value[SETVSZ];
    const struct opt *o;
    INT i, j, num;

    for (i=0 ; i < NOPTS ; i++) {
        for (j=0 ; j < opts[i].count ; j++) {
            num=opts[i].num+j*opts[i].step;
            o=bynumber(num,name);
            if (*start != '\0' && !sameto((CHAR *)start,name)) {
                continue;
            }
            if (opts[i].step == 4 && *start == '\0'
             && sameas((CHAR *)dbsOpt(71+j*4),"NONE")) {
                continue;               /* no nodelist in this slot        */
            }
            if (dbsSetGet(name,value)) {
                fprintf(f,CLRSET "%-9s* " CLRTXT "%s\n",name,value);
                continue;
            }
            msgvalue(o,num,value);
            if (*start == '\0' && o->digits != 0
             && (sameas(value,"NONE") || o->type == T_HEX
              || (o->type == T_NUM && sameas(value,"0")))) {
                continue;               /* unused members of a family      */
            }
            fprintf(f,CLRSET "%-9s  " CLRTXT "%s\n",name,value);
        }
    }
}

VOID
dbsEditKey(CHAR *key)                   /* who besides MASTER may edit     */
{
    CHAR value[SETVSZ];

    if (!dbsSetGet("EDITKEY",value)) {
        strcpy(value,"SYSOP");
    }
    stzcpy(key,value,KEYSIZ);
}

VOID
dbsSetInit(VOID)
{
    setbb=dfaOpen("DBSSET.DAT",sizeof(struct setrec),NULL);
}

GBOOL
dbsTakeBadPw(VOID)                      /* default: hang up                */
{
    static CHAR value[SETVSZ];

    return(dbsSetGet("BADPASS",value) && sameas(value,"ACCEPT"));
}

/*--- file echoes into the File Libraries, while the board is up (once ----*/

/* DBSMail - FidoNet mailer / tosser for Worldgroup
   (C) Copyright DachshBoard Software
   DBSTIN.C - file echoes into the File Libraries, while the board is up
   (once DBSTIC.EXE in the nightly cleanup)
   Each TIC area is mapped to a library online.  A .TIC in the secure
   inbound whose file is there, whole, is posted: the file moves into the
   library with its description.  Anything wrong moves to INBOUND\BADTIC.
*/

/* File Libraries are looked up while running, so DBSMail loads without them */
static struct fllib *(*pfind)(const CHAR *);
static CHAR *(*pcompkey)(const CHAR *,const CHAR *);
static CHAR *(*pdat2srt)(const CHAR *);
static DFAFILE **pflf, **pflk;

#define libfind (*pfind)
#define compkey (*pcompkey)
#define dat2srt (*pdat2srt)
#define flfdat  (*pflf)
#define flkdat  (*pflk)

#define EVERY     60                    /* seconds between looks           */
#define PIECE   8192

static CHAR tindir[80];

static GBOOL
libbind(const CHAR *name,  /* GALFIL function name */
        VOID *where)       /* pointer to set */
{
#ifdef __MSDOS__
    static USHORT galfil;

    return((galfil != 0 || DosGetModHandle("GALFIL",&galfil) == 0)
          && DosGetProcAddr(galfil,(CHAR *)name,(PFN *)where) == 0);
#else
    static HMODULE galfil;
    CHAR low[24];
    FARPROC p;

    if (galfil == NULL && (galfil=GetModuleHandle("GALFIL")) == NULL) {
        return(FALSE);
    }
    stzcpy(low,name,sizeof(low));       /* the exports are in lower case   */
    strlwr(low);
    if ((p=GetProcAddress(galfil,low)) == NULL
     && (p=GetProcAddress(galfil,low+1)) == NULL) {
        return(FALSE);                  /* with or without the underscore  */
    }
    *(FARPROC *)where=p;
    return(TRUE);
#endif
}

GBOOL
dbsFileLibs(VOID)                       /* present, and not switched off?  */
{
    CHAR value[SETVSZ];

    if (dbsSetGet("TICFILES",value) && sameas(value,"OFF")) {
        return(FALSE);
    }
    return(pflk != NULL
          || (libbind("_LIBFIND",&pfind) && libbind("_COMPKEY",&pcompkey)
          && libbind("_DAT2SRT",&pdat2srt) && libbind("_FLFDAT",&pflf)
          && libbind("_FLKDAT",&pflk)));
}

static GBOOL
mapped(const CHAR *area,  /* file echo */
       CHAR *lib,         /* library out */
       CHAR *app,         /* A or U out */
       CHAR *pw)          /* password out */
{
    CHAR name[SETNSZ], value[SETVSZ];

    if (strlen(area)+5 > SETNSZ) {
        return(FALSE);
    }
    sprintf(name,"TIC %s",area);
    strupr(name);
    if (!dbsSetGet(name,value)) {
        return(FALSE);
    }
    pw[0]='\0';
    return(sscanf(value,"%8s %c %23s",
                  DBSBUFN(lib,9),DBSCHR(app),DBSBUFN(pw,24)) >= 2);
}

GBOOL
dbsTicSet(const CHAR *area,  /* file echo */
          const CHAR *lib,   /* library, or "" to remove */
          const CHAR *app,   /* A or U */
          const CHAR *pw)    /* password */
{
    CHAR name[SETNSZ], value[SETVSZ];

    if (strlen(area)+5 > SETNSZ || strlen(lib) >= FLNAMESZ
     || strlen(pw) > 23 || (*lib != '\0' && !dbsFileLibs())) {
        return(FALSE);
    }
    sprintf(name,"TIC %s",area);
    strupr(name);
    if (*lib == '\0') {
        return(dbsSetPut(name,NULL));
    }
    if (libfind((CHAR *)lib) == NULL) {
        return(FALSE);
    }
    sprintf(value,"%s %c %s",lib,toupper(*app) == 'U' ? 'U' : 'A',pw);
    return(dbsSetPut(name,value));
}

VOID
dbsTicList(FILE *f)
{
    CHAR name[SETNSZ], value[SETVSZ];
    INT n=0;

    fprintf(f,CLRTXT "\nTIC area -> library, A(pproved) or U(napproved), password:\n");
    strcpy(name,"TIC ");
    while (dbsSetNext(name,name,value) && sameto("TIC ",name)) {
        fprintf(f,CLRSET "  %-24s " CLRTXT "%s\n",name+4,value);
        n++;
    }
    if (n == 0) {
        fprintf(f,CLRWRN "  none: .TIC files are left in the inbound\n");
    }
}

static VOID
setaside(const CHAR *tic,   /* TIC file */
         const CHAR *file,  /* file it describes */
         const CHAR *why)   /* why, for the log */
{
    CHAR from[128], to[128];

    sprintf(to,"%.100s\\BADTIC",tindir);
    mkdir(to);
    sprintf(from,"%.100s\\%.12s",tindir,tic);
    sprintf(to,"%.100s\\BADTIC\\%.12s",tindir,tic);
    unlink(to);
    rename(from,to);
    if (*file != '\0') {
        sprintf(from,"%.100s\\%.12s",tindir,file);
        sprintf(to,"%.100s\\BADTIC\\%.12s",tindir,file);
        unlink(to);
        rename(from,to);
    }
    sprintf(from,"%.12s, moved to BADTIC",tic);
    writetolog((CHAR *)why,from);
}

static GBOOL
crcof(const CHAR *path,  /* the file */
      ULONG *crc,        /* its CRC-32 out */
      LONG *size)        /* its size out */
{
    static CHAR buf[PIECE];
    FILE *f;
    size_t n;

    if ((f=fopen(path,FOPRB)) == NULL) {
        return(FALSE);
    }
    *crc=0;
    *size=0;
    while ((n=fread(buf,1,sizeof(buf),f)) > 0) {
        *crc=dbscrc32(*crc,buf,n);
        *size+=n;
    }
    fclose(f);
    return(TRUE);
}

static GBOOL
move(const CHAR *from, const CHAR *to)  /* rename, or copy across drives   */
{
    static CHAR buf[PIECE];
    FILE *in, *out;
    size_t n;
    GBOOL ok=TRUE;

    unlink(to);
    if (rename(from,to) == 0) {
        return(TRUE);
    }
    if ((in=fopen(from,FOPRB)) == NULL) {
        return(FALSE);
    }
    if ((out=fopen(to,FOPWB)) == NULL) {
        fclose(in);
        return(FALSE);
    }
    while (ok && (n=fread(buf,1,sizeof(buf),in)) > 0) {
        ok=fwrite(buf,1,n,out) == n;
    }
    fclose(in);
    if (fclose(out) != 0 || !ok) {
        unlink(to);
        return(FALSE);
    }
    unlink(from);
    return(TRUE);
}

static LONG
rounded(const struct fllib *lib,  /* the library */
        LONG size)                /* file size */
{
    return(lib->cluster == 0 ? size
          : (size+lib->cluster-1)/lib->cluster*lib->cluster);
}

static VOID
keyword(const CHAR *word,  /* one keyword */
        const CHAR *file,  /* file name */
        const CHAR *lib)   /* library */
{
    struct key7 k;

    setmem(&k,sizeof(k),0);
    stzcpy(k.keyword,word,FLKEYSIZ);
    stzcpy(k.filname,file,FLFILENM);
    stzcpy(k.libname,lib,FLNAMESZ);
    dfaSetBlk(flkdat);
    if (!dfaAcqEQ(NULL,&k,0)) {
        dfaInsertDup(&k);
    }
    dfaRstBlk();
}

static VOID
keywords(const CHAR *text,  /* description */
         const CHAR *file,  /* file name */
         const CHAR *lib)   /* library */
{
    CHAR word[FLKEYSIZ];
    INT n=0, count=0;

    for ( ; count < 40 ; text++) {
        if (isalnum(*text)) {
            if (n < sizeof(word)-1) {
                word[n++]=(CHAR)toupper(*text);
            }
            continue;
        }
        if (n > 2) {
            word[n]='\0';
            keyword(word,file,lib);
            count++;
        }
        n=0;
        if (*text == '\0') {
            break;
        }
    }
}

static VOID
record(struct fllib *lib,       /* the library */
       const struct dbstic *t,  /* the TIC */
       const struct ffblk *fb,  /* the file on disk */
       GBOOL approved)          /* TRUE: no approval needed */
{
    static union {
        struct flfile f;
        CHAR space[FLFILREC+DESCSIZ];
    } r;
    struct flfile *old;

    dfaSetBlk(flfdat);
    if (dfaAcqEQ(NULL,compkey(lib->libname,(CHAR *)t->file),COMPLF)) {
        old=(struct flfile *)flfdat->data;
        if (lib->numfiles > 0) {
            lib->numfiles--;
        }
        lib->totbytes-=rounded(lib,old->siz);
        if (sameas(old->udate,NOTAPPED) && lib->appwait > 0) {
            lib->appwait--;
        }
        dfaDelete();
    }
    setmem(&r,sizeof(r),0);
    stzcpy(r.f.libname,lib->libname,FLNAMESZ);
    stzcpy(r.f.filname,t->file,FLFILENM);
    stzcpy(r.f.udate,approved ? dat2srt(ncdate(today())) : NOTAPPED,DATESZ);
    r.f.utime=now();
    r.f.siz=fb->ff_fsize;
    stzcpy(r.f.fdate,dat2srt(ncdate(fb->ff_fdate)),DATESZ);
    r.f.tim=fb->ff_ftime;
    stzcpy(r.f.numdls,spr(NUMSZP,0L),NUMSZ);
    stzcpy(r.f.ulby,"Sysop",UIDSIZ);
    stzcpy(r.f.desc,*t->desc != '\0' ? t->desc : t->file,DESCSIZ);
    dfaInsertV(&r,(USHORT)(FLFILREC+strlen(r.f.desc)+1));
    dfaRstBlk();
    lib->numfiles++;
    lib->totbytes+=rounded(lib,r.f.siz);
    if (approved) {
        lib->newfiles[0]++;
    }
    else {
        lib->appwait++;
    }
    lib->flags|=LIBCHN;
    keywords(t->file,t->file,lib->libname);
    keywords(r.f.desc,t->file,lib->libname);
}

/*
 * taken - on disk or listed already?
 */
static GBOOL
taken(const struct fllib *lib,  /* the library */
      const CHAR *dir,          /* its folder */
      const CHAR *name)         /* file name */
{
    CHAR path[128];
    struct ffblk fb;
    GBOOL listed;

    sprintf(path,"%.100s\\%.12s",dir,name);
    if (fnd1st(&fb,path,0)) {
        return(TRUE);
    }
    dfaSetBlk(flfdat);
    listed=dfaAcqEQ(NULL,compkey((CHAR *)lib->libname,(CHAR *)name),COMPLF);
    dfaRstBlk();
    return(listed);
}

/*
 * spare - NAME~1.EXT and so on
 */
static GBOOL
spare(const struct fllib *lib,  /* the library */
      const CHAR *dir,          /* its folder */
      const CHAR *name,         /* file name */
      CHAR *to)                 /* free name out */
{
    const CHAR *ext=strchr(name,'.');
    INT i, base=ext == NULL ? strlen(name) : (INT)(ext-name);

    for (i=1 ; i < 100 ; i++) {
        dbsputf(to,"%.*s~%d%.4s",base > (i < 10 ? 6 : 5) ? (i < 10 ? 6 : 5)
              : base,name,i,ext == NULL ? "" : ext);
        if (!taken(lib,dir,to)) {
            return(TRUE);
        }
    }
    return(FALSE);
}

/*
 * renameold - give the older file a new name
 */
static VOID
renameold(struct fllib *lib,  /* the library */
          const CHAR *dir,    /* its folder */
          const CHAR *name,   /* file name */
          const CHAR *to)     /* its new name */
{
    static union {
        struct flfile f;
        CHAR space[FLFILREC+DESCSIZ];
    } r;
    CHAR from[128], dest[128];

    sprintf(from,"%.100s\\%.12s",dir,name);
    sprintf(dest,"%.100s\\%.12s",dir,to);
    rename(from,dest);
    setmem(&r,sizeof(r),0);
    dfaSetBlk(flfdat);
    if (dfaAcqEQ(&r,compkey(lib->libname,(CHAR *)name),COMPLF)) {
        dfaDelete();
        stzcpy(r.f.filname,to,FLFILENM);
        dfaInsertV(&r,(USHORT)(FLFILREC+strlen(r.f.desc)+1));
    }
    dfaRstBlk();
    if (r.f.desc[0] != '\0') {
        keywords(to,to,lib->libname);
        keywords(r.f.desc,to,lib->libname);
    }
}

/*
 * one - TRUE if the .TIC was dealt with
 */
static GBOOL
one(const CHAR *tic)
{
    static struct dbstic t;
    static struct ffblk fb;
    CHAR path[128], to[128], line[256], lib[FLNAMESZ], app, pw[24];
    CHAR dir[128], name[TICNAME], mode[SETVSZ];
    struct fllib *libptr;
    ULONG crc;
    LONG size;
    FILE *f;

    sprintf(path,"%.100s\\%.12s",tindir,tic);
    if ((f=fopen(path,FOPRA)) == NULL) {
        return(FALSE);
    }
    dbsTicStart(&t);
    while (fgets(line,sizeof(line),f) != NULL) {
        dbsTicLine(&t,line);
    }
    fclose(f);
    if (!dbsTicDone(&t)) {
        setaside(tic,"","Unreadable TIC");
        return(TRUE);
    }
    if (!mapped(t.area,lib,&app,pw)) {
        return(FALSE);                  /* wait until the area is set up   */
    }
    if (*pw != '\0' && !sameas(pw,t.pw)) {
        setaside(tic,t.file,"TIC password wrong");
        return(TRUE);
    }
    sprintf(path,"%.100s\\%s",tindir,t.file);
    if (!fnd1st(&fb,path,0)) {
        return(FALSE);                  /* the file is not here yet        */
    }
    if (!crcof(path,&crc,&size)) {
        return(FALSE);
    }
    if ((t.hassize && size != t.size) || (t.hascrc && crc != t.crc)) {
        setaside(tic,t.file,"TIC size or CRC wrong");
        return(TRUE);
    }
    if ((libptr=libfind(lib)) == NULL || (libptr->flags&FLGDOS)) {
        sprintf(line,"%.30s -> %s",t.area,lib);
        setaside(tic,t.file,spr("No usable library %s",line));
        return(TRUE);
    }
    if (libptr->path[0] != '\0') {
        stzcpy(to,libptr->path,PATHSIZE);
        if (to[strlen(to)-1] == '\\') {
            to[strlen(to)-1]='\0';
        }
    }
    else {
        stzcpy(to,libptr->libname,FLNAMESZ);
    }
    name[0]='\0';
    if (taken(libptr,to,t.file)) {
        if (!dbsSetGet("TICDUP",mode)) {
            strcpy(mode,"RENAMENEW");
        }
        if (sameas(mode,"DENY")
         || (!sameas(mode,"OVERWRITE") && !spare(libptr,to,t.file,name))) {
            setaside(tic,t.file,"TIC file name already in the library");
            return(TRUE);
        }
        if (sameas(mode,"RENAMEOLD")) {
            renameold(libptr,to,t.file,name);
            name[0]='\0';
        }
        else if (sameas(mode,"OVERWRITE")) {
            name[0]='\0';
        }
    }
    stzcpy(dir,to,sizeof(dir));
    sprintf(to,"%.100s\\%.12s",dir,*name != '\0' ? name : t.file);
    if (!move(path,to)) {
        setaside(tic,t.file,"Could not move into the library");
        return(TRUE);
    }
    if (*name != '\0') {
        stzcpy(t.file,name,sizeof(t.file));
    }
    record(libptr,&t,&fb,app != 'U');
    sprintf(path,"%.100s\\%.12s",tindir,tic);
    unlink(path);
    sprintf(line,"%s (%.30s) to %s",t.file,t.area,libptr->libname);
    writetolog("File echo posted",line);
    return(TRUE);
}

VOID
dbsTicScan(VOID)                        /* one .TIC dealt with per call    */
{
    static struct ffblk fb;
    CHAR path[128];
    GBOOL more;

    if (!dbsFileLibs()) {
        return;
    }
    stzcpy(tindir,inbound,sizeof(tindir));
    sprintf(path,"%.100s\\*.TIC",tindir);
    for (more=fnd1st(&fb,path,0) ; more ; more=fndnxt(&fb)) {
        if (one(fb.ff_name)) {
            break;
        }
    }
}

static VOID
tick(VOID)
{
    dbsTicScan();
    dbsMsgScan();
    exportnetmail();
    rtkick(EVERY,tick);
}

VOID
dbsTicInit(VOID)                        /* take in an old DBSTIC.CFG       */
{
    CHAR line[200], app[4], tic[8], area[40], lib[40], dir[80], pw[24];
    FILE *f;

    if ((f=fopen("DBSTIC.CFG",FOPRA)) != NULL) {
        while (fgets(line,sizeof(line),f) != NULL) {
            pw[0]='\0';
            if (line[0] != ';'
             && sscanf(line,"%3s %7s %39s %39s %79s %23s",
                       DBSBUFN(app,4),DBSBUFN(tic,8),DBSBUFN(area,40),
                       DBSBUFN(lib,40),DBSBUFN(dir,80),DBSBUFN(pw,24)) >= 5) {
                dbsTicSet(area,lib,app,pw);
            }
        }
        fclose(f);
        unlink("DBSTIC.OLD");
        rename("DBSTIC.CFG","DBSTIC.OLD");
    }
    rtkick(EVERY,tick);
}

/*--- keeping the nodelist, and the DBS NodeView module -------------------*/

/* DBSMail - FidoNet mailer / tosser for Worldgroup
   (C) Copyright DachshBoard Software
   DBSNODE.C - keeping the nodelist, and the DBS NodeView module
   The nodelist work earlier versions did offline (DBSMAILM from the
   nightly batch file) is done here, a little at a time:
   - a zipped nodediff is unpacked,
   - a nodediff that matches the current list is applied,
   - DBSNODE.DAT is rebuilt when any configured list has changed.
   Nodediffs are taken from the protected inbound folder and from the
   BBS folder, never from the unprotected inbound folder.  Used nodediffs
   are moved to <inbound>\OLDDIFF; nothing is deleted.
*/

#define NODENO01    71                  /* four options per list           */
#define NODEDF01    72
#define BBSPRMT    148
#define ADDRPRMT   149
#define SYSPPRMT   150
#define STOPLIST   156
#define VIEWPRMT   159
#define VIEWANS    160
#define INVALID    250
#define NODEBAN    253
#define NODELDT    254
#define NOVIEW     261

#define NLISTS      10
#define BATCH      100                  /* records or lines per second     */
#define IDLE       600                  /* seconds between looks           */
#define HISTORY    "DBSNODE.HST"
#define PAGE        10

#define LOOK         0                  /* what the timer is doing         */
#define UNZIP        1
#define DIFF         2
#define WIPE         3
#define LOAD         4
#define FULL         5

struct nodelist {
    CHAR base[80];                      /* path and name, no extension     */
    CHAR diff[80];                      /* nodediff name, "" if none       */
    UINT zone;
    CHAR file[96];                      /* the newest list found           */
};

static struct nodelist *lists;
static INT nlists;
static DFAFILE *nodebb;
static INT doing=LOOK;
static struct dbsdiff *nd;
static struct dbszip *ndzip;
static FILE *lf;
static INT curlist, difflist;
static CHAR diffpath[96], newpath[96], temppath[96], unzipdir[96];
static CHAR *nline;
static struct dbsnl nlstate;
static LONG nloaded;
static CHAR *nlsig, *history;
static GBOOL warned;

struct viewer {
    LONG abs;                           /* last record shown               */
    INT key;
};
static struct viewer *viewers;

#define SIGSIZ    (NLISTS*128)

static VOID nodework(VOID);

static VOID
diffdone(const CHAR *path)              /* put a used nodediff aside       */
{
    CHAR aside[96];

    sprintf(aside,"%.80s\\OLDDIFF",inbound);
    dbsSetAside(path,aside);
}

static VOID
fullnames(CHAR *stage,CHAR *aside)      /* work folders for full lists     */
{
    dbsputf(stage,"%.80s\\NLNEW\\",inbound);
    dbsputf(aside,"%.80s\\OLDDIFF",inbound);
}

static GBOOL
startfull(struct nodelist *l,const CHAR *dir,INT plain) /* a whole new list? */
{
    CHAR stage[96], aside[96], out[DBS_NL_PATH];

    fullnames(stage,aside);
    switch (dbsNewList(dir,l->base,plain,stage,aside,ndzip,out)) {
    case DBS_NL_UNPACK:
        stzcpy(diffpath,out,sizeof(diffpath));
        stzcpy(unzipdir,stage,sizeof(unzipdir));
        doing=FULL;
        return(TRUE);
    case DBS_NL_MOVED:
        writetolog("New nodelist",out);
        break;
    case DBS_NL_BAD:
        writetolog("Cannot use nodelist",out);
        break;
    }
    return(FALSE);
}

static const CHAR *
extension(const CHAR *name)
{
    const CHAR *p=strrchr(name,'.');

    return(p == NULL ? "" : p+1);
}

static GBOOL
daynumber(const CHAR *ext)
{
    return(isdigit(ext[0]) && isdigit(ext[1]) && isdigit(ext[2])
       && ext[3] == '\0');
}

static VOID
nodefold(const CHAR *path,CHAR *dir)    /* "x\y\z" gives "x\y\"            */
{
    CHAR *p;

    stzcpy(dir,path,80);
    p=strrchr(dir,'\\');
    if (p == NULL) {
        p=strrchr(dir,':');
    }
    if (p == NULL) {
        dir[0]='\0';
    }
    else {
        p[1]='\0';
    }
}

static VOID
newest(struct nodelist *l, CHAR *sig)   /* find it and describe it         */
{
    struct ffblk fb;
    CHAR spec[96], dir[80], best[GCMAXFNM];
    ULONG when, bestwhen=0, size=0;
    GBOOL found;

    best[0]='\0';
    nodefold(l->base,dir);
    sprintf(spec,"%.80s.*",l->base);
    for (found=fnd1st(&fb,spec,0) ; found ; found=fndnxt(&fb)) {
        if (!daynumber(extension(fb.ff_name))) {
            continue;
        }
        when=((ULONG)(UINT)fb.ff_fdate << 16)+(UINT)fb.ff_ftime;
        if (best[0] == '\0' || when > bestwhen
         || (when == bestwhen && strcmp(extension(fb.ff_name),
                                  extension(best)) > 0)) {
            stzcpy(best,fb.ff_name,GCMAXFNM);
            bestwhen=when;
            size=fb.ff_fsize;
        }
    }
    l->file[0]='\0';
    if (best[0] != '\0') {
        sprintf(l->file,"%.80s%.12s",dir,best);
        dbsputf(sig+strlen(sig),"%.80s %u %lu %lu\n",l->file,l->zone,
              bestwhen,size);
    }
}

/*
 * startdiff - start on a waiting nodediff
 */
static GBOOL
startdiff(struct nodelist *l,  /* the nodelist */
          const CHAR *dir)     /* folder the diffs arrive in */
{
    struct ffblk fb;
    CHAR spec[96], path[96];
    const CHAR *ext;
    GBOOL found;
    INT rc;

    sprintf(spec,"%.80s%.12s.*",dir,l->diff);
    for (found=fnd1st(&fb,spec,0) ; found ; found=fndnxt(&fb)) {
        ext=extension(fb.ff_name);
        sprintf(path,"%.80s%.12s",dir,fb.ff_name);
        if (toupper(ext[0]) == 'Z' && isdigit(ext[1]) && isdigit(ext[2])) {
            if (dbsZipOpen(ndzip,path)) {
                const CHAR *p=strrchr(l->diff,'\\');

                ndzip->stem=(p == NULL) ? l->diff : p+1;
                stzcpy(diffpath,path,sizeof(diffpath));
                sprintf(unzipdir,"%.80s\\",inbound);
                doing=UNZIP;
                return(TRUE);
            }
            writetolog("Cannot unpack nodediff",path);
            diffdone(path);
            continue;
        }
        if (!daynumber(ext) || l->file[0] == '\0') {
            continue;
        }
        sprintf(temppath,"%.80s.$$$",l->base);
        sprintf(newpath,"%.80s.%.3s",l->base,ext);
        if (sameas(newpath,l->file)) {
            continue;
        }
        rc=dbsDiffOpen(nd,l->file,path,temppath);
        if (rc == 0) {
            stzcpy(diffpath,path,sizeof(diffpath));
            doing=DIFF;
            return(TRUE);
        }
    }                                   /* -2: for another week, leave it  */
    return(FALSE);
}

static VOID
look(VOID)                              /* anything to do?                 */
{
    FILE *f;
    CHAR dir[96];
    INT i, n, missing=-1;

    nlsig[0]='\0';
    for (i=0 ; i < nlists ; i++) {      /* whole lists that have come in   */
        difflist=i;
        sprintf(dir,"%.80s\\",inbound);
        if (startfull(&lists[i],dir,TRUE)
         || startfull(&lists[i],"",FALSE)) {    /* zipped, BBS folder */
            return;
        }
    }
    for (i=0 ; i < nlists ; i++) {
        newest(&lists[i],nlsig);
        if (lists[i].file[0] == '\0') {
            missing=i;
        }
    }
    for (i=0 ; i < nlists ; i++) {
        if (lists[i].diff[0] == '\0') {
            continue;
        }
        difflist=i;
        sprintf(dir,"%.80s\\",inbound);
        if (startdiff(&lists[i],dir)) {
            return;
        }
        if (startdiff(&lists[i],"")) {  /* the BBS folder           */
            return;
        }
    }
    if (nlists == 0) {
        return;
    }
    if (missing >= 0) {                 /* keep what we have               */
        if (!warned) {
            writetolog("Nodelist not found",lists[missing].base);
            warned=TRUE;
        }
        return;
    }
    warned=FALSE;
    history[0]='\0';
    if ((f=fopen(HISTORY,FOPRB)) != NULL) {
        n=fread(history,1,SIGSIZ-1,f);
        history[n]='\0';
        fclose(f);
    }
    if (strcmp(history,nlsig) != 0) {
        unlink(HISTORY);                /* an interrupted build starts over */
        nloaded=0;
        doing=WIPE;
        writetolog("Compiling the nodelist","started");
    }
}

static VOID
loadstep(VOID)
{
    struct dbsnoderec rec;
    CHAR what[40];
    FILE *f;
    INT i;

    if (lf == NULL) {
        if (curlist == nlists) {
            if ((f=fopen(HISTORY,FOPWB)) != NULL) {
                fputs(nlsig,f);
                fclose(f);
            }
            sprintf(what,"%ld systems",nloaded);
            writetolog("Compiled the nodelist",what);
            doing=LOOK;
            return;
        }
        if ((lf=fopen(lists[curlist].file,FOPRB)) == NULL) {
            writetolog("Cannot read nodelist",lists[curlist].file);
            doing=LOOK;
            return;
        }
        dbsNlStart(&nlstate,lists[curlist].zone);
    }
    dfaSetBlk(nodebb);
    for (i=0 ; i < BATCH ; i++) {
        if (fgets(nline,NL_LINE,lf) == NULL) {
            fclose(lf);
            lf=NULL;
            curlist++;
            break;
        }
        if (dbsNlLine(&nlstate,nline,&rec) && dfaInsertDup(&rec)) {
            nloaded++;
        }
    }
    dfaRstBlk();
}

static VOID
nodework(VOID)                          /* once a second while busy        */
{
    struct dbsnoderec rec;
    INT i, rc, delay=1;

    switch (doing) {
    case LOOK:
        look();
        if (doing == LOOK) {
            delay=IDLE;
        }
        break;
    case UNZIP:
        if ((rc=dbsZipNext(ndzip,unzipdir)) != 1) {
            dbsZipClose(ndzip);
            if (rc < 0) {
                writetolog("Cannot unpack nodediff",diffpath);
            }
            diffdone(diffpath);
            doing=LOOK;
        }
        break;
    case FULL:
        if ((rc=dbsZipNext(ndzip,unzipdir)) != 1) {
            CHAR aside[96], stage[96], out[DBS_NL_PATH];

            dbsZipClose(ndzip);
            fullnames(stage,aside);
            if (rc == 0 && dbsNewListTake(stage,lists[difflist].base,aside,out)
                           == DBS_NL_MOVED) {
                writetolog("New nodelist",out);
            }
            else {
                writetolog("Cannot use nodelist",diffpath);
            }
            diffdone(diffpath);
            doing=LOOK;
        }
        break;
    case DIFF:
        if ((rc=dbsDiffStep(nd,BATCH*5,temppath)) == 1) {
            break;
        }
        if (rc == 0 && rename(temppath,newpath) == 0) {
            writetolog("Nodediff applied",newpath);
        }
        else {
            unlink(temppath);
            writetolog("Nodediff FAILED, list unchanged",diffpath);
        }
        diffdone(diffpath);
        doing=LOOK;
        break;
    case WIPE:
        dfaSetBlk(nodebb);
        for (i=0 ; i < BATCH && dfaAcqLO(&rec,0) ; i++) {
            dfaDelete();
        }
        dfaRstBlk();
        if (i < BATCH) {
            curlist=0;
            doing=LOAD;
        }
        break;
    case LOAD:
        loadstep();
        break;
    }
    rtkick(delay,nodework);
}


/*
 * nodepage - a page of the nodelist
 */
static VOID
nodepage(struct dbsnoderec *rec,  /* record found */
         GBOOL found)             /* TRUE if there was one */
{
    struct viewer *v=&viewers[usrnum];
    CHAR addr[40], line[200];
    INT n=0;

    while (found) {
        sprintf(addr,"%u:%u/%u.%u",rec->zone,rec->net,rec->node,rec->point);
        rec->phone[NL_FIELD-1]='\0';
        rec->sysop[NL_FIELD-1]='\0';
        rec->name[NL_FIELD-1]='\0';
        sprintf(line,getmsg(NODELDT),addr,
              (rec->flags&NL_CM) ? "Y" : "N",
              (rec->flags&NL_ZONE) ? "Y" : "N",
              (rec->flags&NL_REGION) ? "Y" : "N",
              (rec->flags&NL_HOST) ? "Y" : "N",
              (rec->flags&NL_HUB) ? "Y" : "N",
              rec->phone,rec->sysop,rec->name);
        prf("%s",line);
        v->abs=dfaAbs();
        if (++n == PAGE) {
            prf("\rENTER for more, X to stop: ");
            usrptr->substt=5;
            return;
        }
        found=dfaAcqLock(rec,NULL,-1,6,0);
    }
    prfmsg(VIEWPRMT);
    usrptr->substt=1;
}

static VOID
search(const CHAR *what, INT key)       /* by address (0), sysop, name     */
{
    struct dbsnoderec rec;
    CHAR text[NL_FIELD];
    UINT a[4];
    GBOOL found;

    viewers[usrnum].key=key;
    dfaSetBlk(nodebb);
    if (key == 0) {
        a[0]=a[1]=a[2]=a[3]=0;
        if (sscanf(what,"%u:%u/%u.%u",&a[0],&a[1],&a[2],&a[3]) < 1) {
            dfaRstBlk();
            prfmsg(INVALID);
            prfmsg(VIEWPRMT);
            usrptr->substt=1;
            return;
        }
        found=dfaAcqGE(&rec,a,0);
    }
    else {
        setmem(text,sizeof(text),0);
        stzcpy(text,what,sizeof(text));
        found=dfaAcqGE(&rec,text,(SHORT)key);
    }
    if (found) {
        prfmsg(NODEBAN);
        nodepage(&rec,TRUE);
    }
    else {
        prfmsg(NOVIEW);
        prfmsg(VIEWPRMT);
        usrptr->substt=1;
    }
    dfaRstBlk();
}

static GBOOL
dbsnodeview(VOID)                       /* the DBS NodeView module         */
{
    struct dbsnoderec rec;
    GBOOL stay=1;
    CHAR ch;

    setmbk(dbsmb);
    rstrin();
    ch=(CHAR)toupper(input[0]);
    switch (usrptr->substt) {
    case 0:
        prfmsg(VIEWANS);
        if (doing == WIPE || doing == LOAD) {
            prf("\rThe nodelist is being rebuilt; results are incomplete.\r");
        }
        prfmsg(VIEWPRMT);
        usrptr->substt=1;
        break;
    case 1:
        if (ch == 'X') {
            stay=0;
        }
        else if (ch == 'A') {
            prfmsg(ADDRPRMT);
            usrptr->substt=2;
        }
        else if (ch == 'N') {
            prfmsg(BBSPRMT);
            usrptr->substt=3;
        }
        else if (ch == 'S') {
            prfmsg(SYSPPRMT);
            usrptr->substt=4;
        }
        else {
            if (ch != '\0' && ch != '?') {
                prfmsg(INVALID);
            }
            else {
                prfmsg(VIEWANS);
            }
            prfmsg(VIEWPRMT);
        }
        break;
    case 2:
    case 3:
    case 4:
        if (input[0] == '\0') {
            prfmsg(VIEWPRMT);
            usrptr->substt=1;
        }
        else {
            search(input,usrptr->substt == 2 ? 0
                     : usrptr->substt == 3 ? 2 : 1);
        }
        break;
    case 5:
        if (ch == 'X') {
            prfmsg(STOPLIST);
            prfmsg(VIEWPRMT);
            usrptr->substt=1;
            break;
        }
        dfaSetBlk(nodebb);
        if (dfaAcqAbs(&rec,viewers[usrnum].abs,
                      (SHORT)viewers[usrnum].key)) {
            nodepage(&rec,dfaAcqLock(&rec,NULL,-1,6,0));
        }
        else {
            prfmsg(VIEWPRMT);
            usrptr->substt=1;
        }
        dfaRstBlk();
        break;
    }
    outprf(usrnum);
    rstmbk();
    return(stay);
}

static struct module viewmod={
    "",
    NULL,
    dbsnodeview,
    dfsthn,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL
};

static VOID
configure(VOID)
{
    CHAR value[SETVSZ], *s, *p;
    struct nodelist *l;
    INT i;

    for (i=0 ; i < NLISTS ; i++) {
        stzcpy(value,dbsOpt(NODENO01+4*i),SETVSZ);
        s=value;
        if (*s == '\0' || sameas(s,"NONE")) {
            continue;
        }
        l=&lists[nlists];
        if ((p=strrchr(s,',')) != NULL) {
            l->zone=(UINT)atoi(p+1);
            *p='\0';
        }
        stzcpy(l->base,s,sizeof(l->base));
        if ((p=strrchr(l->base,'.')) != NULL && daynumber(p+1)) {
            *p='\0';
        }
        s=(CHAR *)dbsOpt(NODEDF01+4*i);
        if (!sameas(s,"NONE")) {
            stzcpy(l->diff,s,sizeof(l->diff));
        }
        nlists++;
    }
}

/*
 * dbsNodePhone - the number in the nodelist
 */
GBOOL
dbsNodePhone(const struct dbsnode *node,  /* the system */
             CHAR *phone,                 /* its number out */
             INT size)                    /* room in it */
{
    static struct dbsnoderec rec;
    UINT a[4];
    GBOOL found;

    a[0]=node->zone;
    a[1]=node->net;
    a[2]=node->node;
    a[3]=node->point;
    dfaSetBlk(nodebb);
    found=dfaAcqEQ(&rec,a,0);
    dfaRstBlk();
    if (found) {
        stzcpy(phone,rec.phone,size < NL_FIELD ? size : NL_FIELD);
    }
    return(found);
}

VOID
dbsNodeInit(VOID)
{
    lists=(struct nodelist *)alczer(NLISTS*sizeof(struct nodelist));
    nd=(struct dbsdiff *)alczer(sizeof(struct dbsdiff));
    ndzip=(struct dbszip *)alczer(sizeof(struct dbszip));
    nline=(CHAR *)alczer(NL_LINE);
    nlsig=(CHAR *)alczer(SIGSIZ);
    history=(CHAR *)alczer(SIGSIZ);
    viewers=(struct viewer *)alczer(nterms*sizeof(struct viewer));
    nodebb=dfaOpen("DBSNODE.DAT",sizeof(struct dbsnoderec),NULL);
    configure();
    stzcpy(viewmod.descrp,gmdnam("DBSVIEW.MDF"),MNMSIZ);
    register_module(&viewmod);
    rtkick(20,nodework);
}
