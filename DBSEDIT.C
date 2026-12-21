/****************************************************************************
 *                                                                          *
 *   DBSMail - FidoNet mailer / tosser for Worldgroup               v2.10d  *
 *                                                                          *
 *   DBSEDIT.C - the DachshBoard Edit module (Sysop commands)               *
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
   Every list goes to a work file which is then shown a screen at a time,
   so no command depends on keeping a database position between lines.
   Open to MASTER and to holders of the key named by EDITKEY (SYSOP).
*/

#include "gcomm.h"
#include "majorbbs.h"
#include "gme.h"
#include "dfaapi.h"
#include "fsdbbs.h"
#include "dbstoss.h"
#include "dbsrout.h"
#include "dbsmod.h"
#include "dbsfind.h"
#include "DBSCRT.H"

#define ADDADDR1   151
#define ADDADDR2   152
#define ADDADDR3   153
#define ADDADDR4   154
#define ADDADDR5   155
#define MAINPRMT   157
#define MAINANS    158
#define ALREADYP   176
#define CLEAREDQ   177
#define POLLHELP   178
#define HELPAOLL   183
#define HELPDOLL   184
#define ADDAREAS   190
#define RECORDOK   191
#define RECORDEX   192
#define RECORDDE   193
#define RECORDNF   194
#define RECORDUP   195
#define RECORDCN   196
#define WELCANS    147
#define ZONEHEAD   145
#define ZONETEXT   146
#define POLLWAIT   173
#define POLLADDR   174
#define STOPHELP   175
#define LISTEXPT   182
#define CHEATERR   189
#define LOGHEAD    197
#define APERROR    218
#define APUPDATE   219
#define APRADDED   220
#define LPDONE     227
#define ANERROR    230
#define LNENDBN    239
#define ENTRADDR   241
#define CRASHOK    242
#define CRASHNO    243
#define NOQUEUEF   255
#define ONLINEH    256
#define ONLINED    257
#define ONLINEBG   258
#define ONLINET    259
#define LOGNONE    201
#define LOGRMOK    200
#define LOGNORM    199
#define HELPDREA   202
#define HELPLODE   203
#define LNODEBAN   204
#define HELPDODE   205
#define DELADDR1   206
#define DELADDR2   207
#define AROUTE1    208
#define AROUTE2    209
#define MAILTYPE   210
#define LROUTE2    212
#define DROUTE1    213
#define LPOLL1     214
#define LPOLL2     215
#define APHELP     217
#define DPHELP     221
#define DPNOTFND   222
#define DPDELOK    223
#define LPHEAD     225
#define LPDETAIL   226
#define LPEMPTY    228
#define ANADDRE    229
#define ANUPDOK    231
#define ANADDOK    232
#define DNHELP     233
#define DNNOFND    234
#define DNDELOK    235
#define LNHEAD     237
#define LNDETAIL   238
#define LNEMPTY    240
#define STARTSHR   247
#define ENDSHR     248
#define NOTHOURS   249
#define INVALID    250
#define MUSTDEL    251
#define MAXCALLS   252
#define NODELDT    254
#define DBSFORM1   265                  /* the FORM pages, in order        */

#define PAGE        20
#define MAXLIST    500                  /* nodes listed by one LNODE       */
#define ROUTELEN    45
#define PWDLEN      18
#define PHONELEN    40
#define FEEDLEN    208
#define FEEDKEY     88
#define TAGSIZ      80

#define CMD          1                  /* substates                       */
#define MORE         2
#define N_ADR        3
#define N_CRASH      4
#define N_SYSOP      5
#define N_NAME       6
#define N_PHONE      7
#define R_FROM       8
#define R_TO         9
#define R_TYPE      10
#define R_START     11
#define R_END       12
#define R_MAX       13

struct editor {
    LONG pos;                           /* in the work file                */
    INT page;                           /* FORM page being edited          */
    INT absorb;                         /* stray input after a FORM        */
    INT state;                          /* ours, given back after a FORM   */
    struct dbsnoderec node;             /* ANODE being entered             */
    CHAR route[ROUTELEN];               /* AROUTE being entered            */
    CHAR last[128];                     /* for RE                          */
};

#define FORMS        4                  /* pages of the settings form      */
#define NFORM ((INT)(sizeof(formfld)/sizeof(formfld[0])))

static CHAR *formspec[FORMS]={       /* field specs, page by page       */
    "ORIGIN TEARLINE NONFIDO ALLOWNFD(ALT=YES ALT=NO MULTICHOICE) "
     "HIDEAKA1 HIDEAKA2 HIDEAKA3 DBSPFX DBSNAM DBSDSC DBSXMP "
     "SHWLOG(ALT=YES ALT=NO MULTICHOICE) LOGMSGOK SENCING CHAR4SNC "
     "DONE(ALT=SAVE ALT=QUIT MULTICHOICE)",
    "INBND OUTBND OUTPKTS MHSOUT TSHCAN LOGFILE LOGLVL LOGLVL2 MAXMCOLS "
     "DUPENUMB DONE(ALT=SAVE ALT=QUIT MULTICHOICE)",
    "DEFFLV(ALT=HOLD ALT=CRASH ALT=NORMAL MULTICHOICE) AUTOPOLL KICKOFF "
     "MAXTIMER NONTIMER AUTOCR PREDIAL POSTDIAL STRTCHN ENDCHN NOCALLCN "
     "NOHSTIME NOHETIME NOHUMALW HIBAUD FLAGS "
     "DONE(ALT=SAVE ALT=QUIT MULTICHOICE)",
    "DBSKEY DBSATKY DBSRRKY FREQKEY DBSCHG DBSATCH DBSPKCH DBSRRCH "
     "DONE(ALT=SAVE ALT=QUIT MULTICHOICE)"
};

static const struct formfld {
    INT page;
    const CHAR *name;
    INT width;                          /* as long as its field            */
} formfld[]={
    {0,"ORIGIN",47},
    {0,"TEARLINE",52},
    {0,"NONFIDO",28},
    {0,"ALLOWNFD",3},
    {0,"HIDEAKA1",20},
    {0,"HIDEAKA2",20},
    {0,"HIDEAKA3",20},
    {0,"DBSPFX",3},
    {0,"DBSNAM",15},
    {0,"DBSDSC",36},
    {0,"DBSXMP",39},
    {0,"SHWLOG",3},
    {0,"LOGMSGOK",15},
    {0,"SENCING",38},
    {0,"CHAR4SNC",3},
    {1,"INBND",39},
    {1,"OUTBND",39},
    {1,"OUTPKTS",39},
    {1,"MHSOUT",36},
    {1,"TSHCAN",36},
    {1,"LOGFILE",45},
    {1,"LOGLVL",5},
    {1,"LOGLVL2",5},
    {1,"MAXMCOLS",5},
    {1,"DUPENUMB",5},
    {2,"DEFFLV",6},
    {2,"AUTOPOLL",5},
    {2,"KICKOFF",4},
    {2,"MAXTIMER",3},
    {2,"NONTIMER",3},
    {2,"AUTOCR",4},
    {2,"PREDIAL",19},
    {2,"POSTDIAL",19},
    {2,"STRTCHN",2},
    {2,"ENDCHN",2},
    {2,"NOCALLCN",2},
    {2,"NOHSTIME",8},
    {2,"NOHETIME",8},
    {2,"NOHUMALW",15},
    {2,"HIBAUD",10},
    {2,"FLAGS",20},
    {3,"DBSKEY",15},
    {3,"DBSATKY",15},
    {3,"DBSRRKY",15},
    {3,"FREQKEY",15},
    {3,"DBSCHG",6},
    {3,"DBSATCH",6},
    {3,"DBSPKCH",6},
    {3,"DBSRRCH",6}
};

static struct editor *eds;
static INT formsiz;                     /* FSD room the largest page needs */
static DFAFILE *pwdf, *phonef, *nodef, *routef, *feedf;
static FILE *out;                       /* the list being made             */

static VOID
workname(CHAR *path)  /* path out */
{
    dbsprintf(path,120,"%.100s\\ED%04X.TMP",outbound,usrnum);
}

static GBOOL
openlist(VOID)
{
    CHAR path[128];

    workname(path);
    return((out=fopen(path,FOPWB)) != NULL); /* keep message CRs */
}

/*
 * sameshape - a Sysop's text used as a format
 */
static GBOOL
sameshape(const CHAR *fmt,   /* the Sysop's text */
          const CHAR *want)  /* conversions it must have, e.g. "sd" */
{
    for ( ; *fmt != '\0' ; fmt++) {
        if (*fmt == '%') {
            if (*++fmt == '%') {
                continue;
            }
            while (*fmt == '-' || *fmt == '0' || isdigit(*fmt)) {
                fmt++;
            }
            if (*fmt == '\0' || *fmt != *want++) {
                return(FALSE);
            }
        }
    }
    return(*want == '\0');
}

static VOID
showpage(VOID)                          /* the next screen of the list     */
{
    CHAR path[128], line[200];
    struct editor *e=&eds[usrnum];
    FILE *f;
    INT n, c, len;

    workname(path);
    if ((f=fopen(path,FOPRB)) != NULL) {
        fseek(f,e->pos,SEEK_SET);
        for (n=0,len=0 ; n < PAGE && (c=fgetc(f)) != EOF ; ) {
            if (c == '\r' || c == '\n') {
                line[len++]='\r';
                n++;
            }
            else {
                line[len++]=(CHAR)c;
            }
            if (line[len-1] == '\r' || len == sizeof(line)-1) {
                line[len]='\0';
                prf("%s",line);
                len=0;
            }
        }
        line[len]='\0';
        prf("%s",line);
        e->pos=ftell(f);
        n=fgetc(f);
        fclose(f);
        if (n != EOF) {
            prf(CLRTXT "\rENTER for more, X to stop: ");
            usrptr->substt=MORE;
            return;
        }
    }
    unlink(path);
    prfmsg(MAINPRMT);
    usrptr->substt=CMD;
}

static VOID
closelist(VOID)
{
    fclose(out);
    eds[usrnum].pos=0;
    showpage();
}

static VOID
ask(VOID)                               /* for the next command            */
{
    prfmsg(MAINPRMT);
    usrptr->substt=CMD;
}

static VOID
menu(VOID)
{
    prfmsg(MAINANS);
    prf(CLRCMD "??" CLRTXT " more commands: calling, options, file requests"
        " and echoes, packets");        /* MAINPRMT ends the line          */
    ask();
}

static VOID
more(VOID)                              /* the commands MAINANS lacks      */
{
    prf(CLRTXT "\rCalling: "
        CLRCMD "LHOST  HOST <addr> <host> [port] [minutes]  DHOST <addr>\r"
        "         INSECURE <addr> ON|OFF  LISTEN <port>|OFF  MAXIN <n>"
        "  MAXOUT <n>\r"
        CLRTXT "Options: " CLRCMD "SET [name] [value]  FORM      "
        CLRTXT "Editor access: " CLRCMD "EDITKEY [key|NONE]\r"
        CLRTXT "AreaFix allow lists: " CLRCMD "SET ALLOW01 <file>,<uplink>"
        CLRTXT ", then " CLRCMD "ALLOW\r"
        CLRTXT "Daily upkeep, now: " CLRCMD "MAINT\r"
        CLRTXT "File requests: "
        CLRCMD "FREQDIR <folder> [password]  DFREQDIR <folder>  LFREQ\r"
        CLRTXT "File echoes: "
        CLRCMD "TIC <area> <library> [A|U] [password]  DTIC  LTIC  TICNOW\r"
        "             TICFILES ON|OFF  TICDUP "
        CLRTXT "<what to do with a name in use>\r"
        CLRCMD "AREAIMPORT <file> [zone]  AREAEXPORT <file>  PKTINFO <packet>\r"
        "MSGDIR <folder> [zone]|OFF  MSGNOW  MHSNOW\r"
        CLRTXT "Wrong session password: " CLRCMD "BADPASS HANGUP|ACCEPT\r"
        CLRTXT "Modem calls: " CLRCMD "DIAL ON|OFF  "
        CLRTXT "(" CLRCMD "SET STRTCHN, ENDCHN, PREDIAL"
        CLRTXT "; " CLRCMD "AN" CLRTXT " numbers)\r"
        CLRCMD "HELP <command>  SETUP " CLRTXT "(what to set first)\r");
    ask();
}

static VOID
done(INT msg)                           /* say one thing, ask again        */
{
    prfmsg(msg);
    prfmsg(MAINPRMT);
    usrptr->substt=CMD;
}

static VOID
say(const CHAR *text)                   /* a result, then ask again        */
{
    prf(CLRTXT "\r%s\r",text);
    prfmsg(MAINPRMT);
    usrptr->substt=CMD;
}

static VOID
warn(const CHAR *text)                  /* a refusal, then ask again       */
{
    prf(CLRWRN "\r%s\r",text);
    prfmsg(MAINPRMT);
    usrptr->substt=CMD;
}

static VOID
sayif(GBOOL ok,                         /* a result or a refusal           */
      const CHAR *good,                 /*   said when ok                  */
      const CHAR *bad)                  /*   warned when not               */
{
    if (ok) {
        say(good);
    }
    else {
        warn(bad);
    }
}

static VOID
usage(const CHAR *text)                 /* how a command is typed          */
{
    prf(CLRCMD "\r%s\r",text);
    prfmsg(MAINPRMT);
    usrptr->substt=CMD;
}

static VOID
adrtext(const struct dbsnode *a,  /* address, maybe with wildcards */
        CHAR *s)                  /* text out */
{
    CHAR *p=s;

    if (a->zone == 0xFFFF) {
        DBSSTRCPY(s,2,"*");
        return;
    }
    p+=dbsprintf(p,8,"%u:",a->zone);
    if (a->net == 0xFFFF) {
        DBSSTRCPY(p,2,"*");
        return;
    }
    p+=dbsprintf(p,8,"%u/",a->net);
    if (a->node == 0xFFFF) {
        DBSSTRCPY(p,2,"*");
        return;
    }
    p+=dbsprintf(p,8,"%u.",a->node);
    if (a->point == 0xFFFF) {
        DBSSTRCPY(p,2,"*");
        return;
    }
    dbsprintf(p,8,"%u",a->point);
}

static GBOOL
pattern(const CHAR *s,struct dbsnode *a) /* an address, '*' allowed        */
{
    CHAR work[40], *star;

    memset(a,0,sizeof(*a));
    if (strcmp(s,"*") == 0) {
        a->zone=0xFFFF;
        return(TRUE);
    }
    stzcpy(work,s,sizeof(work));
    if ((star=strchr(work,'*')) == NULL) {
        return((GBOOL)nodeaddress(work,a));
    }
    if (star[1] != '\0' || star == work) {
        return(FALSE);
    }
    switch (star[-1]) {
    case ':':
        a->zone=(USHORT)atoi(work);
        a->net=0xFFFF;
        return(a->zone != 0);
    case '/':
        DBSSTRCPY(star,2,"0");
        if (!nodeaddress(work,a)) {
            return(FALSE);
        }
        a->node=0xFFFF;
        return(TRUE);
    case '.':
        star[-1]='\0';
        if (!nodeaddress(work,a)) {
            return(FALSE);
        }
        a->point=0xFFFF;
        return(TRUE);
    }
    return(FALSE);
}

/*--- the settings form ---------------------------------------------------*/

/*
 * fieldof - a page's field number n, as an index into formfld[]
 */
static INT
fieldof(INT page,  /* page, from 0 */
        INT n)     /* field number on it */
{
    INT i;

    for (i=0 ; i < NFORM ; i++) {
        if (formfld[i].page == page && n-- == 0) {
            return(i);
        }
    }
    return(-1);
}

/*
 * shown - a setting's value as its field shows it
 */
static VOID
shown(INT f,                            /* index into formfld[]            */
      CHAR *value)                      /* SETVSZ                          */
{
    dbsOptValue(formfld[f].name,value);
    if ((INT)strlen(value) > formfld[f].width) {
        value[formfld[f].width]='\0';
    }
}

/*
 * formvfy - each field as it is left: SET's own rules
 */
static INT
formvfy(INT fldno,     /* field number */
        CHAR *answer)  /* what was typed */
{
    CHAR value[SETVSZ];
    INT f;

    if ((f=fieldof(eds[usrnum].page,fldno)) >= 0) {
        stzcpy(value,answer,SETVSZ);
        shown(f,value);
        if (strcmp(value,answer) != 0) {    /* only what was changed   */
            stzcpy(value,answer,SETVSZ);
            if (dbsOptCheck(formfld[f].name,value) == 1) {
                fsdouc('\7');
                return(VFYREJ);
            }
        }
    }
    return(vfyadn(fldno,answer));
}

/*
 * formdun - the form is done: keep what changed
 */
static VOID
formdun(GBOOL save)  /* TRUE for SAVE, FALSE for QUIT */
{
    struct editor *e=&eds[usrnum];
    CHAR was[SETVSZ], now[SETVSZ];
    INT n, f, kept=0, later=0, live=0;

    setmbk(dbsmb);
    usrptr->state=e->state;
    usrptr->substt=CMD;
    e->absorb=2;
    if (save) {
        for (n=0 ; (f=fieldof(e->page,n)) >= 0 ; n++) {
            shown(f,was);
            fsdfxt(n,now,SETVSZ);
            if (strcmp(was,now) == 0) {
                continue;
            }
            switch (dbsOptSet(formfld[f].name,now)) {
            case 2:
                kept++;
                live=1;
                break;
            case 3:
                kept++;
                later++;
                break;
            default:
                prf(CLRWRN "\rNot saved: %s\r",formfld[f].name);
                break;
            }
        }
        if (live) {
            dbsReload();
            dbsPollReload();
        }
        prf(CLRTXT "\r%d setting(s) saved",kept);
        prf(later > 0 ? ", %d of them in use after the next BBS restart.\r"
                    : ".\r",later);
    }
    else {
        prf(CLRTXT "\rNothing saved.\r");
    }
    prfmsg(MAINPRMT);
    rstmbk();
}

/*
 * form - one page of the settings form (ANSI users)
 */
static VOID
form(INT page)                          /* 1 to FORMS                      */
{
    struct editor *e=&eds[usrnum];
    CHAR value[SETVSZ], *p;
    INT n, f;

    if (page < 1 || page > FORMS) {
        usage("FORM [1-4]   1 system, 2 folders and log, 3 calling,"
              " 4 keys and charges");
        return;
    }
    if (!(usaptr->ansifl&ANSON) || usaptr->scnfse < 23
     || usaptr->scnwid < 80) {
        warn("FORM needs ANSI and an 80 by 24 screen; SET does the same.");
        return;
    }
    e->page=page-1;
    e->state=usrptr->state;
    setmem(prfbuf,PFBSIZ,0);
    fsdroom(DBSFORM1+e->page,formspec[e->page],1);
    p=vdatmp;
    for (n=0 ; (f=fieldof(e->page,n)) >= 0 ; n++) {
        shown(f,value);
        p+=dbsprintf(p,(UINT)formsiz-(UINT)(p-vdatmp),"%s=%s",formfld[f].name,value)+1;
    }
    *p='\0';
    fsdapr(vdaptr,formsiz,vdatmp);
    fsdbkg(fsdrft());
    fsdego(formvfy,formdun);
}

/*--- passwords and phone number edits ------------------------------------*/

static VOID
addpassword(const CHAR *adr, const CHAR *pw)
{
    CHAR rec[PWDLEN];
    struct dbsnode node;

    if (!nodeaddress(adr,&node) || *pw == '\0' || strlen(pw) > 9) {
        done(APHELP);
        return;
    }
    dfaSetBlk(pwdf);
    if (dfaAcqEQ(rec,&node,0)) {
        setmem(rec+sizeof(node),PWDLEN-sizeof(node),0);
        DBSCOPY(rec+sizeof(node),pw);
        dfaUpdateDup(rec);
        done(APUPDATE);
    }
    else {
        setmem(rec,PWDLEN,0);
        memcpy(rec,&node,sizeof(node));
        DBSCOPY(rec+sizeof(node),pw);
        done(dfaInsertDup(rec) ? APRADDED : APERROR);
    }
    dfaRstBlk();
}

static VOID
delpassword(const CHAR *adr)
{
    CHAR rec[PWDLEN];
    struct dbsnode node;

    if (!nodeaddress(adr,&node)) {
        done(DPHELP);
        return;
    }
    dfaSetBlk(pwdf);
    if (dfaAcqEQ(rec,&node,0)) {
        dfaDelete();
        done(DPDELOK);
    }
    else {
        done(DPNOTFND);
    }
    dfaRstBlk();
}

static VOID
listpasswords(VOID)
{
    CHAR rec[PWDLEN+1];
    const struct dbsnode *a=(const struct dbsnode *)rec;
    GBOOL found;

    dfaSetBlk(pwdf);
    found=dfaAcqLO(rec,0);
    if (!found) {
        done(LPEMPTY);
    }
    else if (openlist()) {
        fprintf(out,"%s",getmsg(LPHEAD));
        for ( ; found ; found=dfaAcqLock(rec,NULL,-1,6,0)) {
            rec[PWDLEN]='\0';
            fprintf(out,getmsg(LPDETAIL),rec+sizeof(*a),a->zone,a->net,
                  a->node,a->point);
        }
        fprintf(out,"%s",getmsg(LPDONE));
        closelist();
    }
    dfaRstBlk();
}

static VOID
phoneedit(const CHAR *from,  /* number as listed */
          const CHAR *to)    /* number to dial */
{
    CHAR rec[PHONELEN], key[20];

    if (*from == '\0' || *to == '\0' || strlen(from) > 19 || strlen(to) > 19) {
        done(ANADDRE);
        return;
    }
    setmem(key,sizeof(key),0);
    strcpy(key,from);
    dfaSetBlk(phonef);
    if (dfaAcqEQ(rec,key,0)) {
        setmem(rec+20,20,0);
        DBSCOPY(rec+20,to);
        dfaUpdateDup(rec);
        done(ANUPDOK);
    }
    else {
        setmem(rec,PHONELEN,0);
        strcpy(rec,from);
        DBSCOPY(rec+20,to);
        done(dfaInsertDup(rec) ? ANADDOK : ANERROR);
    }
    dfaRstBlk();
}

static VOID
delphone(const CHAR *from)
{
    CHAR rec[PHONELEN], key[20];

    if (*from == '\0') {
        done(DNHELP);
        return;
    }
    setmem(key,sizeof(key),0);
    stzcpy(key,from,sizeof(key));
    dfaSetBlk(phonef);
    if (dfaAcqEQ(rec,key,0)) {
        dfaDelete();
        done(DNDELOK);
    }
    else {
        done(DNNOFND);
    }
    dfaRstBlk();
}

static VOID
listphones(VOID)
{
    CHAR rec[PHONELEN+1];
    GBOOL found;

    dfaSetBlk(phonef);
    found=dfaAcqLO(rec,0);
    if (!found) {
        done(LNEMPTY);
    }
    else if (openlist()) {
        fprintf(out,"%s",getmsg(LNHEAD));
        for ( ; found ; found=dfaAcqLock(rec,NULL,-1,6,0)) {
            rec[19]=rec[39]=rec[40]='\0';
            fprintf(out,getmsg(LNDETAIL),rec,rec+20);
        }
        fprintf(out,"%s",getmsg(LNENDBN));
        closelist();
    }
    dfaRstBlk();
}

/*
 * dbsPhoneEdit - AN: the longest "from" that fits
 */
VOID
dbsPhoneEdit(const CHAR *number,  /* number as listed */
             CHAR *dial,          /* number to dial out */
             INT size)            /* room in it */
{
    CHAR rec[PHONELEN+1], to[21];
    INT len, best=0;
    GBOOL found;

    stzcpy(dial,number,size);
    dfaSetBlk(phonef);
    for (found=dfaAcqLO(rec,0) ; found
                         ; found=dfaAcqLock(rec,NULL,-1,6,0)) {
        rec[19]=rec[39]=rec[40]='\0';
        len=strlen(rec);
        if (len > best && strncmp(number,rec,len) == 0) {
            best=len;
            stzcpy(to,rec+20,sizeof(to));
        }
    }
    dfaRstBlk();
    if (best != 0) {                    /* "-" takes the front part off    */
        dbsputf(dial,"%.20s%.*s",strcmp(to,"-") == 0 ? "" : to,size-22,
              number+best);
    }
}

/*--- nodelist entries ----------------------------------------------------*/

static VOID
delnode(const CHAR *adr)
{
    struct dbsnoderec rec;
    struct dbsnode node;

    if (!nodeaddress(adr,&node)) {
        done(HELPDODE);
        return;
    }
    dfaSetBlk(nodef);
    if (dfaAcqEQ(&rec,&node,0)) {
        dfaDelete();
        done(DELADDR1);
    }
    else {
        done(DELADDR2);
    }
    dfaRstBlk();
}

static INT
compare(const struct dbsnoderec *r,  /* nodelist record */
        const struct dbsnode *a)     /* address */
{
    if (r->zone != a->zone) {
        return(r->zone < a->zone ? -1 : 1);
    }
    if (r->net != a->net) {
        return(r->net < a->net ? -1 : 1);
    }
    if (r->node != a->node) {
        return(r->node < a->node ? -1 : 1);
    }
    return(0);                          /* all points of the last one      */
}

static VOID
listnodes(const CHAR *from,  /* first address */
          const CHAR *to)    /* last address, or "" for one */
{
    struct dbsnoderec rec;
    struct dbsnode first, last;
    CHAR adr[40];
    GBOOL found;
    INT n=0;

    if (!nodeaddress(from,&first)
     || !nodeaddress(*to == '\0' ? from : to,&last)) {
        done(HELPLODE);
        return;
    }
    if (!openlist()) {
        return;
    }
    fprintf(out,"%s\n",getmsg(LNODEBAN));
    dfaSetBlk(nodef);
    for (found=dfaAcqGE(&rec,&first,0) ;
        found && compare(&rec,&last) <= 0 && n < MAXLIST ;
        found=dfaAcqLock(&rec,NULL,-1,6,0), n++) {
        sprintf(adr,"%u:%u/%u.%u",rec.zone,rec.net,rec.node,rec.point);
        rec.phone[NL_FIELD-1]=rec.sysop[NL_FIELD-1]='\0';
        rec.name[NL_FIELD-1]='\0';
        fprintf(out,getmsg(NODELDT),adr,
              (rec.flags&NL_CM) ? "Y" : "N",(rec.flags&NL_ZONE) ? "Y" : "N",
              (rec.flags&NL_REGION) ? "Y" : "N",
              (rec.flags&NL_HOST) ? "Y" : "N",(rec.flags&NL_HUB) ? "Y" : "N",
              rec.phone,rec.sysop,rec.name);
    }
    dfaRstBlk();
    fprintf(out,CLRTXT "\n%d listed.\n",n);
    closelist();
}

/*--- routes --------------------------------------------------------------*/

static GBOOL
routeexists(const struct dbsnode *from)
{
    CHAR rec[ROUTELEN];
    struct dbsnode key=*from;
    GBOOL found;

    dfaSetBlk(routef);
    found=dfaAcqEQ(rec,&key,0);
    dfaRstBlk();
    return(found);
}

static VOID
saveroute(VOID)
{
    GBOOL ok;

    dfaSetBlk(routef);
    ok=dfaInsertDup(eds[usrnum].route);
    dfaRstBlk();
    done(ok ? RECORDOK : RECORDEX);
}

static VOID
delroute(const CHAR *adr)
{
    CHAR rec[ROUTELEN];
    struct dbsnode from;

    if (!pattern(adr,&from)) {
        done(DROUTE1);
        return;
    }
    dfaSetBlk(routef);
    if (dfaAcqEQ(rec,&from,0)) {
        dfaDelete();
        done(RECORDDE);
    }
    else {
        done(RECORDNF);
    }
    dfaRstBlk();
}

static VOID
showroute(VOID)
{
    static const CHAR *names[]={"","HOLD","CRASH","NORMAL","SPECIAL"};
    CHAR rec[ROUTELEN], from[40], to[40];
    const struct dbsnode *a=(const struct dbsnode *)rec;
    GBOOL found;
    INT f;

    dfaSetBlk(routef);
    found=dfaAcqLO(rec,0);
    if (!found) {
        done(LROUTE2);
    }
    else if (openlist()) {
        fprintf(out,CLRTXT "\n%-18s %-18s %s\n","Mail for","goes to","Type");
        for ( ; found ; found=dfaAcqLock(rec,NULL,-1,6,0)) {
            adrtext(a,from);
            if (a[1].net == 0) {
                strcpy(to,"(direct)");
            }
            else {
                adrtext(a+1,to);
            }
            f=dbsFlavor(rec+16);
            fprintf(out,CLRSET "%-18s %-18s %s",from,to,names[f]);
            if (f == FLV_SPECIAL) {
                fprintf(out,"  %s",nctime(*(USHORT *)(rec+23)));
                fprintf(out," to %s, %u tries",nctime(*(USHORT *)(rec+25)),
                      *(USHORT *)(rec+19));
            }
            fprintf(out,"\n");
        }
        closelist();
    }
    dfaRstBlk();
}

/*--- pass-through feeds --------------------------------------------------*/

static GBOOL
feed(const CHAR *tag,            /* echo tag */
     const struct dbsnode *adr,  /* system fed */
     CHAR *rec)                  /* record out */
{
    static CHAR key[FEEDKEY];

    memset(key,0,sizeof(key));
    stzcpy(key,tag,TAGSIZ);
    memcpy(key+TAGSIZ,adr,sizeof(*adr));
    return(dfaAcqEQ(rec,key,0));
}

static VOID
addarea(CHAR *tag, const CHAR *adr)
{
    static CHAR rec[FEEDLEN];
    struct dbsnode node;

    if (*tag == '\0' || !nodeaddress(adr,&node)) {
        done(ADDAREAS);
        return;
    }
    strupr(tag);
    dfaSetBlk(feedf);
    if (feed(tag,&node,rec)) {
        done(RECORDEX);
    }
    else {
        memset(rec,0,sizeof(rec));
        stzcpy(rec,tag,TAGSIZ);
        memcpy(rec+TAGSIZ,&node,sizeof(node));
        done(dfaInsertDup(rec) ? RECORDOK : RECORDEX);
    }
    dfaRstBlk();
}

static VOID
delarea(const CHAR *tag, const CHAR *adr)
{
    static CHAR rec[FEEDLEN];
    struct dbsnode node;

    if (*tag == '\0' || !nodeaddress(adr,&node)) {
        done(HELPDREA);
        return;
    }
    dfaSetBlk(feedf);
    if (feed(tag,&node,rec)) {
        dfaDelete();
        done(RECORDDE);
    }
    else {
        done(RECORDNF);
    }
    dfaRstBlk();
}

static VOID
lareas(VOID)                            /* area tag and who takes it       */
{
    static CHAR rec[FEEDLEN];
    CHAR adr[40], tag[TAGSIZ];
    GBOOL found;

    dfaSetBlk(feedf);
    tag[0]='\0';
    for (found=dfaAcqLO(rec,0) ; found ; found=dfaAcqLock(rec,NULL,-1,6,0)) {
        rec[TAGSIZ-1]='\0';
        if (!sameas(rec,tag)) {
            stzcpy(tag,rec,TAGSIZ);
            fprintf(out,CLRSET "\n%s\n    " CLRTXT,tag);
        }
        adrtext((struct dbsnode *)(rec+TAGSIZ),adr);
        fprintf(out,"%s  ",adr);
    }
    dfaRstBlk();
    fprintf(out,"\n");
}

static VOID
areasimport(const CHAR *path, UINT zone) /* an AREAS.BBS file               */
{
    static CHAR line[300], rec[FEEDLEN];
    static struct dbsnode list[40];
    CHAR tag[TOOLTAG];
    INT i, n, areas=0, added=0;
    FILE *f;

    if ((f=fopen(path,FOPRA)) == NULL) {
        warn("Cannot open that file.");
        return;
    }
    while (fgets(line,sizeof(line),f) != NULL) {
        n=dbsAreasLine(line,zone,tag,list,40);
        if (n == 0 || strlen(tag) >= TAGSIZ) {
            continue;
        }
        strupr(tag);
        areas++;
        dfaSetBlk(feedf);
        for (i=0 ; i < n ; i++) {
            if (!feed(tag,&list[i],rec)) {
                memset(rec,0,sizeof(rec));
                stzcpy(rec,tag,TAGSIZ);
                memcpy(rec+TAGSIZ,&list[i],sizeof(list[i]));
                added+=dfaInsertDup(rec) ? 1 : 0;
            }
        }
        dfaRstBlk();
    }
    fclose(f);
    prf(CLRTXT "\r%d area(s) read, %d new link(s) added.\r",areas,added);
}

static VOID
areasexport(const CHAR *path)
{
    static CHAR rec[FEEDLEN];
    CHAR adr[40], tag[TAGSIZ];
    GBOOL found;
    FILE *f;

    if ((f=fopen(path,FOPRB)) != NULL) {
        fclose(f);
        warn("That file exists already; choose another name.");
        return;
    }
    if ((f=fopen(path,FOPWA)) == NULL) {
        warn("Cannot create that file.");
        return;
    }
    tag[0]='\0';
    dfaSetBlk(feedf);
    for (found=dfaAcqLO(rec,0) ; found ; found=dfaAcqLock(rec,NULL,-1,6,0)) {
        rec[TAGSIZ-1]='\0';
        if (!sameas(rec,tag)) {
            stzcpy(tag,rec,TAGSIZ);
            fprintf(f,"%sFILLER %s",ftell(f) == 0L ? "" : "\n",tag);
        }
        adrtext((struct dbsnode *)(rec+TAGSIZ),adr);
        fprintf(f," %s",adr);
    }
    dfaRstBlk();
    fprintf(f,"\n");
    fclose(f);
    say("Written.");
}

static VOID
packetinfo(const CHAR *name)            /* who a packet is from and to     */
{
    CHAR path[128];
    FILE *f;

    if (strchr(name,'\\') != NULL || strchr(name,':') != NULL) {
        stzcpy(path,name,sizeof(path));
    }
    else {
        sprintf(path,"%.100s\\%.20s",inbound,name);
    }
    if (*name == '\0' || (f=fopen(path,FOPRB)) == NULL) {
        usage("PKTINFO <packet>  (a name in the inbound, or a full path)");
        return;
    }
    if (openlist()) {
        if (dbsPktList(f,out) < 0) {
            fprintf(out,CLRWRN "Not a mail packet.\n");
        }
        closelist();
    }
    fclose(f);
}

/*
 * cmdline - does a help line start with a command (a word in capitals)?
 */
static GBOOL
cmdline(const CHAR *s)
{
    INT n;

    while (*s == ' ') {
        s++;
    }
    for (n=0 ; isupper(s[n]) || isdigit(s[n]) ; n++) {
    }
    return(n >= 2 && (s[n] == ' ' || s[n] == '\0'));
}

static VOID
help(const CHAR *topic)                 /* a section of DBSHELP.TXT        */
{
    CHAR line[100], *p, *q;
    GBOOL on=FALSE;
    FILE *f;
    INT n=0;

    if ((f=fopen("DBSHELP.TXT",FOPRA)) == NULL || !openlist()) {
        if (f != NULL) {
            fclose(f);
        }
        menu();
        return;
    }
    fprintf(out,"\n");
    while (fgets(line,sizeof(line),f) != NULL) {
        for (p=line ; *p != '\0' && *p != '\r' && *p != '\n' ; p++) {
        }
        *p='\0';
        if (line[0] == '=') {
            on=FALSE;
            for (p=line+1 ; *p != '\0' ; p=q) {
                if ((q=strchr(p,' ')) != NULL) {
                    *q++='\0';
                }
                else {
                    q=p+strlen(p);
                }
                if (sameas(p,(CHAR *)topic)) {
                    on=TRUE;
                }
            }
        }
        else if (on) {
            fprintf(out,"%s%s\n",cmdline(line) ? CLRCMD : CLRTXT,line);
            n++;
        }
    }
    fclose(f);
    if (n == 0) {
        fprintf(out,CLRWRN "No help on that.  HELP INDEX lists the topics.\n");
    }
    closelist();
}

/*--- files ---------------------------------------------------------------*/

static VOID
addressee(const CHAR *name)             /* "Address to:" for a packet      */
{
    struct dbsnode to;
    CHAR adr[40];
    const CHAR *dot;

    if ((dot=strrchr(name,'.')) != NULL /* not our other file kinds */
     && !sameas((CHAR *)dot,".ATT") && !sameas((CHAR *)dot,".REQ")
     && !sameas((CHAR *)dot,".TMP") && filetoaddress(name,&to)) {
        adrtext(&to,adr);
        fprintf(out,"  to %s",adr);
    }
    fprintf(out,"\n");
}

static VOID
editdir(const CHAR *spec)
{
    CHAR path[128];
    struct ffblk fb;
    struct dbsfind q;
    INT found;
    LONG n=0;

    if (!openlist()) {
        return;
    }
    if (*spec == '\0') {
        sprintf(path,"%.100s\\*.*",outbound);
    }
    else {
        stzcpy(path,spec,100);
        if (strchr(path,'*') == NULL && strchr(path,'?') == NULL) {
            if (path[strlen(path)-1] != '\\') {
                strcat(path,"\\");
            }
            strcat(path,"*.*");
        }
    }
    fprintf(out,CLRTXT "\n%s\n" CLRSET,path);
    for (found=fnd1st(&fb,path,0) ; found && n < 1000 ; found=fndnxt(&fb)) {
        if (strlen(fb.ff_name) == 10 && sameto("ED",fb.ff_name)
         && sameas(fb.ff_name+6,".TMP")) {
            continue;                   /* our own work files              */
        }
        fprintf(out,"%-13s %9ld  %s",fb.ff_name,fb.ff_fsize,ncdate(fb.ff_fdate));
        fprintf(out," %s",nctime(fb.ff_ftime));
        addressee(fb.ff_name);
        n++;
    }
    fprintf(out,CLRTXT "%ld file(s)\n",n);
    if (*spec == '\0') {                /* and the packets waiting         */
        sprintf(path,"%.100s*.*",passdir);
        fprintf(out,CLRTXT "\n%s\n" CLRSET,path);
        for (found=dbsFirstQueued(&q,passdir) ; found
             ; found=dbsNextQueued(&q)) {
            fprintf(out,"%-13s %9ld  ** queued packet",q.name,q.size);
            addressee(q.name);
            n=-1;
        }
        if (n >= 0) {
            fprintf(out,"%s",getmsg(NOQUEUEF));
        }
    }
    closelist();
}

static VOID
showlog(VOID)                           /* the last part of the log        */
{
    CHAR line[200];
    FILE *f;
    LONG size;

    if ((f=fopen(dbsLogName(),FOPRA)) == NULL) {
        done(LOGNONE);
        return;
    }
    if (openlist()) {
        fseek(f,0L,SEEK_END);
        size=ftell(f);
        fseek(f,size > 16000L ? size-16000L : 0L,SEEK_SET);
        if (size > 16000L) {
            fgets(line,sizeof(line),f);
        }
        fprintf(out,"%s",getmsg(LOGHEAD));
        while (fgets(line,sizeof(line),f) != NULL) {
            fprintf(out,"%s",line);
        }
        fclose(f);
        closelist();
    }
    else {
        fclose(f);
    }
}

static VOID
dmail(const CHAR *adr)                  /* set aside what waits for a node */
{
    CHAR from[128], to[128], name[DBS_PKTNAMSIZ];
    struct dbsnode node;
    INT n=0, i;

    if (!nodeaddress(adr,&node)) {
        usage("DMAIL <address>");
        return;
    }
    if (isonline(&node)) {
        warn("A mail session with that system is in progress.");
        return;
    }
    mailname2(&node,name);
    sprintf(to,"%.100s\\DMAIL",outbound);
    mkdir(to);
    for (i=0 ; i < 2 ; i++) {
        if (i == 0) {
            sprintf(from,"%.100s%s",passdir,name);
            sprintf(to,"%.90s\\DMAIL\\%s",outbound,name);
        }
        else {
            sprintf(from,"%.100s\\%s",outbound,name);
            sprintf(to,"%.90s\\DMAIL\\%.8s.LST",outbound,name);
        }
        unlink(to);
        if (rename(from,to) == 0) {
            n++;
        }
    }
    say(n == 0 ? "Nothing is waiting for that system."
             : "Mail removed from the queue (kept in the DMAIL folder).");
}

/*--- the command line ----------------------------------------------------*/

static VOID
command(CHAR *line)
{
    CHAR cmd[16], a[80], b[80], c[20], d[20], e[20], *rest;
    struct dbsnode node;

    cmd[0]=a[0]=b[0]=c[0]=d[0]=e[0]='\0';
    sscanf(line,"%15s %79s %79s %19s %19s %19s",
           DBSBUF(cmd),DBSBUF(a),DBSBUF(b),DBSBUF(c),DBSBUF(d),DBSBUF(e));
    dbsTrace(0,0x0400,"Editor command",cmd); /* no arguments: passwords */
    if (sameas(cmd,"RE")) {
        stzcpy(line,eds[usrnum].last,128);
        cmd[0]=a[0]=b[0]=c[0]=d[0]=e[0]='\0';
        sscanf(line,"%15s %79s %79s %19s %19s %19s",
               DBSBUF(cmd),DBSBUF(a),DBSBUF(b),DBSBUF(c),DBSBUF(d),DBSBUF(e));
    }
    else {
        stzcpy(eds[usrnum].last,line,128);
    }
    for (rest=line ; *rest == ' ' ; rest++) { /* what follows two    */
    }                                             /* words, spaces kept  */
    for ( ; *rest != '\0' && *rest != ' ' ; rest++) {
    }
    for ( ; *rest == ' ' ; rest++) {
    }
    for ( ; *rest != '\0' && *rest != ' ' ; rest++) {
    }
    for ( ; *rest == ' ' ; rest++) {
    }
    if (*cmd == '\0' || sameas(cmd,"?")) {
        menu();
    }
    else if (sameas(cmd,"HELP")) {
        if (*a == '\0') {
            help("INDEX");
        }
        else {
            help(a);
        }
    }
    else if (sameas(cmd,"??")) {
        more();
    }
    else if (sameas(cmd,"FORM")) {
        form(*a == '\0' ? 1 : atoi(a));
    }
    else if (sameas(cmd,"SETUP")) {
        help("SETUP");
    }
    else if (sameas(cmd,"AP")) {
        addpassword(a,b);
    }
    else if (sameas(cmd,"DP")) {
        delpassword(a);
    }
    else if (sameas(cmd,"LP")) {
        listpasswords();
    }
    else if (sameas(cmd,"AN")) {
        phoneedit(a,b);
    }
    else if (sameas(cmd,"DN")) {
        delphone(a);
    }
    else if (sameas(cmd,"LN")) {
        listphones();
    }
    else if (sameas(cmd,"ANODE")) {
        prfmsg(ADDADDR1);
        usrptr->substt=N_ADR;
    }
    else if (sameas(cmd,"DNODE")) {
        delnode(a);
    }
    else if (sameas(cmd,"LNODE")) {
        listnodes(a,b);
    }
    else if (sameas(cmd,"AROUTE")) {
        prfmsg(AROUTE1);
        usrptr->substt=R_FROM;
    }
    else if (sameas(cmd,"DROUTE")) {
        delroute(a);
    }
    else if (sameas(cmd,"LROUTE")) {
        showroute();
    }
    else if (sameas(cmd,"AREA")) {
        addarea(a,b);
    }
    else if (sameas(cmd,"DAREA")) {
        delarea(a,b);
    }
    else if (sameas(cmd,"LAREAS") || sameas(cmd,"LISTAREAS")) {
        if (openlist()) {
            if (sameas(cmd,"LISTAREAS")) {
                dbsListForums(out);
            }
            lareas();
            closelist();
        }
    }
    else if (sameas(cmd,"LISTZONES")) {
        if (openlist()) {
            static CHAR fmt[120];

            fprintf(out,"%s",getmsg(ZONEHEAD));
            stzcpy(fmt,getmsg(ZONETEXT),sizeof(fmt));
            displayzones(out,sameshape(fmt,"ssssss") ? fmt
                      : "%s %20s %20s     %s  %s %s\r");
            closelist();
        }
    }
    else if (sameas(cmd,"APOLL")) {
        struct dbspollrec p;

        memset(&p,0,sizeof(p));
        if (!nodeaddress(a,&node) || (p.time=dctime(b)) == 0xFFFFU
         || (!sameas(c,"ALL") && (p.date=dcdate(c)) == 0xFFFFU)
         || strlen(d) != 7) {
            done(HELPAOLL);
        }
        else {
            p.zone=node.zone;
            p.net=node.net;
            p.node=node.node;
            p.point=node.point;
            strcpy(p.days,d);
            p.tries=(USHORT)(*e == '\0' ? 5 : atoi(e));
            sayif(dbsPollFileAdd(&p),"Poll file created.",
                  "Could not create the poll file.");
        }
    }
    else if (sameas(cmd,"POLLFILES") || sameas(cmd,"PF")
         || sameas(cmd,"APOLLFILE")) {
        if (openlist()) {
            dbsPollFileList(out);
            closelist();
        }
    }
    else if (sameas(cmd,"DPOLL")) {
        if (!isdigit(*a)) {
            done(HELPDOLL);
        }
        else {
            sayif(dbsPollFileDelete(atoi(a)),"Poll file removed.",
                  "Poll file could not be found.");
        }
    }
    else if (sameas(cmd,"POLL")) {
        if (!nodeaddress(a,&node)) {
            done(POLLHELP);
        }
        else if (dbsPollQueued(&node)) {
            done(ALREADYP);
        }
        else {
            dbsPollByHand(&node);
            sayif(dbsCanCall(&node),"Poll queued.",
                  "Queued, but no host is set for that system (see HOST).");
        }
    }
    else if (sameas(cmd,"ALLPOLL") || sameas(cmd,"POLLALL")) {
        dbsCallSoonAll();
        say("Systems with mail that may be sent now will be called.");
    }
    else if (sameas(cmd,"ACTIVE")) {    /* with tries left                 */
        if (openlist()) {
            static CHAR fmt[80];

            fprintf(out,"%s",getmsg(POLLWAIT));
            stzcpy(fmt,getmsg(POLLADDR),sizeof(fmt));
            dbsPollActive(out,sameshape(fmt,"sd") ? fmt : "  %-20s %d\r");
            closelist();
        }
    }
    else if (sameas(cmd,"LISTEXP")) {   /* installed mail exporters        */
        if (openlist()) {
            static CHAR fmt[80];
            const struct expinfo *x;
            INT i, n=numexp();

            stzcpy(fmt,getmsg(LISTEXPT),sizeof(fmt));
            for (i=0 ; i < n ; i++) {
                if ((x=expinf(i)) != NULL) {
                    fprintf(out,sameshape(fmt,"sss") ? fmt
                          : "PREFIX:%s NAME:%s DESC:%s\r",
                          x->prefix,x->name,x->desc);
                }
            }
            closelist();
        }
    }
    else if (sameas(cmd,"LPOLL")) {
        if (openlist()) {
            if (dbsPollQueueList(out,getmsg(LPOLL1)) == 0) {
                fprintf(out,"%s",getmsg(LPOLL2));
            }
            closelist();
        }
    }
    else if (sameas(cmd,"STOP")) {
        if (!nodeaddress(a,&node)) {
            done(STOPHELP);
        }
        else {
            done(dbsPollRemove(&node) ? RECORDDE : RECORDNF);
        }
    }
    else if (sameas(cmd,"CLEARPOLLS") || sameas(cmd,"CLEARQUE")
         || sameas(cmd,"CLEARQUEUE")) {
        dbsPollRemove(NULL);
        done(CLEAREDQ);
    }
    else if (sameas(cmd,"STAT") || sameas(cmd,"STATUS")) {
        if (openlist()) {
            fprintf(out,CLRTXT "\nMail sessions:\n");
            {
                static CHAR fmtd[80], fmtt[160];

                fprintf(out,"%s",getmsg(ONLINEH));
                stzcpy(fmtd,getmsg(ONLINED),sizeof(fmtd));
                stzcpy(fmtt,getmsg(ONLINET),sizeof(fmtt));
                dbsstatusprint(out,
                  sameshape(fmtd,"dssd") ? fmtd : "  %02d %-20s %-20s  %d\r",
                  sameshape(fmtt,"d") ? fmtt : "%d DBSMail user(s) on-line.\r");
            }
            {
                static CHAR fmtbg[80];

                stzcpy(fmtbg,getmsg(ONLINEBG),sizeof(fmtbg));
                dbsCallStatus(out,sameshape(fmtbg,"ss") ? fmtbg
                                        : "  BG %-20s %-20s\r");
            }
            closelist();
        }
    }
    else if (sameas(cmd,"DIR")) {
        editdir(a);
    }
    else if (sameas(cmd,"LOG")) {
        showlog();
    }
    else if (sameas(cmd,"DELLOG")) {
        done(unlink(dbsLogName()) == 0 ? LOGRMOK : LOGNORM);
    }
    else if (sameas(cmd,"DMAIL")) {
        dmail(a);
    }
    else if (sameas(cmd,"RESCAN")) {
        prf(CLRTXT "\r%d echo areas found in the forums.\r",dbsRescan());
        ask();
    }
    else if (sameas(cmd,"ALLOW")) {
        INT n=dbsAllowBuild();

        if (n < 0) {
            warn("Not rebuilt: no allow list is set (SET ALLOW01),"
                 " or one is missing.");
        }
        else {
            prf(CLRTXT "\r%d areas loaded from the allow lists.\r",n);
            ask();
        }
    }
    else if (sameas(cmd,"LFREQ")) {
        if (openlist()) {
            dbsFolderList(out);
            closelist();
        }
    }
    else if (sameas(cmd,"FREQDIR") || sameas(cmd,"DFREQDIR")) {
        if (*a == '\0') {
            usage("FREQDIR <folder> [password]  DFREQDIR <folder>  LFREQ");
        }
        else {
            sayif(dbsFolderSet(a,b,toupper(*cmd) == 'F'),"Saved.",
                  "Not saved.");
        }
    }
    else if (sameas(cmd,"LTIC")) {
        if (openlist()) {
            dbsTicList(out);
            closelist();
        }
    }
    else if (sameas(cmd,"TICFILES")) {
        if (sameas(a,"ON") || sameas(a,"OFF")) {
            sayif(dbsSetPut("TICFILES",a),"Saved.","Not saved.");
        }
        else {
            say(dbsFileLibs() ? "File echoes are on."
               : "File echoes are off, or File Libraries are not loaded.");
        }
    }
    else if (sameas(cmd,"TICDUP")) {
        if (sameas(a,"OVERWRITE") || sameas(a,"DENY")
         || sameas(a,"RENAMENEW") || sameas(a,"RENAMEOLD")) {
            sayif(dbsSetPut("TICDUP",a),"Saved.","Not saved.");
        }
        else {
            usage("TICDUP OVERWRITE|DENY|RENAMENEW|RENAMEOLD"
                  " (RENAMENEW if unset)");
        }
    }
    else if (sameas(cmd,"TICNOW")) {
        dbsTicScan();
        say("Looked for .TIC files; see the LOG.");
    }
    else if (sameas(cmd,"DTIC") && *a != '\0') {
        sayif(dbsTicSet(a,"","",""),"Saved.","Not saved.");
    }
    else if (sameas(cmd,"TIC")) {
        if (*b != '\0' && dbsTicSet(a,b,c,d)) {
            say("Saved.");
        }
        else {
            usage("TIC <area> <library> [A|U] [password]"
                  " (library must exist)");
        }
    }
    else if (sameas(cmd,"AREAIMPORT") && *a != '\0') {
        areasimport(a,*b == '\0' ? ouradr[0].zone : atoi(b));
    }
    else if (sameas(cmd,"AREAEXPORT") && *a != '\0') {
        areasexport(a);
    }
    else if (sameas(cmd,"PKTINFO")) {
        packetinfo(a);
    }
    else if (sameas(cmd,"MSGDIR")) {
        CHAR value[SETVSZ];

        if (*a == '\0') {
            usage("MSGDIR <folder> [zone] | OFF   MSGNOW");
        }
        else {
            sprintf(value,"%.78s %u",a,atoi(b));
            sayif(dbsSetPut("MSGDIR",sameas(a,"OFF") ? NULL : value)
               || sameas(a,"OFF"),"Saved.","Not saved.");
        }
    }
    else if (sameas(cmd,"CHEAT")) {     /* logging and speed, for now      */
        LONG ms=atol(b);

        if ((sameas(a,"1") || sameas(a,"2")) && isdigit(*b) && ms <= 32767L) {
            dbsSetLevel(*a == '2',(INT)ms);
            say(*a == '1' ? "Logging set." : "Logging-2 set.");
        }
        else if ((sameas(a,"3") || sameas(a,"4")) && ms > 0 && ms <= 950) {
            dbsSpeed(*a == '4',ms);
            say(*a == '3' ? "On-line speed set." : "Off-line speed set.");
        }
        else {
            done(CHEATERR);
        }
    }
    else if (sameas(cmd,"BADPASS")) {   /* a wrong session password        */
        if (sameas(a,"ACCEPT") || sameas(a,"HANGUP")) {
            sayif(dbsSetPut("BADPASS",a),"Saved.","Not saved.");
        }
        else {
            say(dbsTakeBadPw()
               ? "Wrong password: accept their mail, send nothing (ACCEPT)."
               : "Wrong password: hang up (HANGUP).");
        }
    }
    else if (sameas(cmd,"DIAL")) {
        if (sameas(a,"ON") || sameas(a,"OFF")) {
            sayif(dbsSetPut("DIAL",a),"Saved.","Not saved.");
        }
        else {
            usage("DIAL ON|OFF   modem calls on lines STRTCHN to ENDCHN");
        }
    }
    else if (sameas(cmd,"MHSNOW")) {
        exportnetmail();
        say("Looked in the MHS folder; see the LOG.");
    }
    else if (sameas(cmd,"MSGNOW")) {
        dbsMsgScan();
        say("Looked for .MSG files; see the LOG.");
    }
    else if (sameas(cmd,"MAINT")) {
        midnight_clean();
        say("Log renumbered, user aliases and allow database rebuilt.");
    }
    else if (sameas(cmd,"DBSVER")) {
        say("DBSMail " VERSION " - DachshBoard Software");
    }
    else if (sameas(cmd,"SET")) {
        CHAR value[SETVSZ];

        if (*rest == '\0') {            /* list, all or by start of name   */
            if (openlist()) {
                fprintf(out,CLRTXT "\n* = set online, others from DBSMAIL.MSG\n");
                dbsOptList(out,a);
                fprintf(out,CLRCMD "\nSET <name> <value>|BLANK|DEFAULT\n");
                closelist();
            }
        }
        else {
            stzcpy(value,rest,SETVSZ);
            switch (strlen(rest) < SETVSZ ? dbsOptSet(a,value) : 1) {
            case 0:
                warn("There is no such setting (SET lists them).");
                break;
            case 1:
                warn("That value is not valid for this setting.");
                break;
            case 2:
                dbsReload();
                dbsPollReload();
                say("Saved, in use now.");
                break;
            default:
                say("Saved, in use after the next BBS restart.");
                break;
            }
        }
    }
    else if (sameas(cmd,"EDITKEY")) {
        CHAR key[KEYSIZ];

        if (*a == '\0') {
            dbsEditKey(key);
            prf(CLRTXT "\rBesides MASTER, this editor is open to key: " CLRSET "%s\r",
               *key == '\0' ? "(none)" : key);
            ask();
        }
        else if (!(usrptr->flags&MASTER)) {
            warn("Only a user with the MASTER key may change that.");
        }
        else if (strlen(a) >= KEYSIZ) {
            usage("EDITKEY <key>|NONE");
        }
        else {
            strupr(a);
            sayif(dbsSetPut("EDITKEY",sameas(a,"NONE") ? "" : a),
                  "Saved.","Not saved.");
        }
    }
    else if (sameas(cmd,"LHOST")) {
        if (openlist()) {
            dbsCfgList(out);
            closelist();
        }
    }
    else if (sameas(cmd,"HOST")) {
        CHAR entry[160];

        if (!nodeaddress(a,&node) || *b == '\0' || strlen(b) > 63) {
            usage("HOST <address> <host name or IP> [port] [minutes]");
        }
        else {
            sprintf(entry,"%s %s %u %u",a,b,*c == '\0' ? 24554 : atoi(c),
                  atoi(d));
            sayif(dbsCfgChange(NULL,&node,entry),"Saved.","Not saved.");
        }
    }
    else if (sameas(cmd,"DHOST")) {
        if (!nodeaddress(a,&node)) {
            usage("DHOST <address>");
        }
        else {
            sayif(dbsCfgChange(NULL,&node,NULL),"Removed.","Not found.");
        }
    }
    else if (sameas(cmd,"INSECURE")) {
        CHAR entry[160];

        if (!nodeaddress(a,&node) || (!sameas(b,"ON") && !sameas(b,"OFF"))) {
            usage("INSECURE <address> ON|OFF");
        }
        else if (sameas(b,"ON")) {
            sprintf(entry,"insecure %s",a);
            warn(dbsCfgChange("insecure",&node,entry)
                ? "Mail may now go to that system WITHOUT a password."
                : "Not saved.");
        }
        else {
            dbsCfgChange("insecure",&node,NULL);
            say("A password is required for that system.");
        }
    }
    else if (sameas(cmd,"LISTEN") || sameas(cmd,"MAXIN")
         || sameas(cmd,"MAXOUT")) {
        CHAR entry[40];
        INT n=atoi(a);

        if (sameas(cmd,"LISTEN") ? (!sameas(a,"OFF") && n <= 0)
                            : (n < 1 || n > 6)) {
            usage("LISTEN <port>|OFF, MAXIN <1-6>, MAXOUT <1-6>");
        }
        else {
            strlwr(cmd);
            sprintf(entry,"%s %d",cmd,n);
            sayif(dbsCfgChange(cmd,NULL,sameas(a,"OFF") ? NULL : entry)
               || sameas(a,"OFF"),"Saved.","Not saved.");
        }
    }
    else {
        done(INVALID);
    }
}

static VOID
entry(CHAR *line)                       /* one line of input               */
{
    struct editor *e=&eds[usrnum];
    struct dbsnode adr;
    CHAR *r=e->route;
    UINT t;

    switch (usrptr->substt) {
    case MORE:
        if (toupper(*line) == 'X') {
            CHAR path[128];

            workname(path);
            unlink(path);
            ask();
        }
        else {
            showpage();
        }
        return;
    case N_ADR:
        memset(&e->node,0,sizeof(e->node));
        if (!nodeaddress(line,&adr)) {
            break;
        }
        e->node.zone=adr.zone;
        e->node.net=adr.net;
        e->node.node=adr.node;
        e->node.point=adr.point;
        prfmsg(ENTRADDR,line);
        prfmsg(ADDADDR2);
        usrptr->substt=N_CRASH;
        return;
    case N_CRASH:
        e->node.flags=(toupper(*line) == 'Y') ? NL_CM : 0;
        prfmsg(e->node.flags ? CRASHOK : CRASHNO);
        prfmsg(ADDADDR3);
        usrptr->substt=N_SYSOP;
        return;
    case N_SYSOP:
        stzcpy(e->node.sysop,line,NL_FIELD);
        prfmsg(ADDADDR4);
        usrptr->substt=N_NAME;
        return;
    case N_NAME:
        stzcpy(e->node.name,line,NL_FIELD);
        prfmsg(ADDADDR5);
        usrptr->substt=N_PHONE;
        return;
    case N_PHONE:
        stzcpy(e->node.phone,line,NL_FIELD);
        dfaSetBlk(nodef);
        if (dfaInsertDup(&e->node)) {
            prf(CLRTXT "\r(A nodelist rebuild replaces entries made by hand.)\r");
            done(RECORDOK);
        }
        else {
            done(RECORDEX);
        }
        dfaRstBlk();
        return;
    case R_FROM:
        memset(r,0,ROUTELEN);
        if (!pattern(line,&adr)) {
            break;
        }
        if (routeexists(&adr)) {
            done(MUSTDEL);
            return;
        }
        memcpy(r,&adr,sizeof(adr));
        prfmsg(AROUTE2);
        usrptr->substt=R_TO;
        return;
    case R_TO:
        if (!nodeaddress(line,&adr)) {
            break;
        }
        if (memcmp(r,&adr,sizeof(adr)) != 0) {
            memcpy(r+sizeof(adr),&adr,sizeof(adr));
        }                              /* to itself: only sets the type   */
        prfmsg(MAILTYPE);
        usrptr->substt=R_TYPE;
        return;
    case R_TYPE:
        t=toupper(*line);
        if (t == 'S') {
            r[16]='S';
            prfmsg(STARTSHR);
            usrptr->substt=R_START;
        }
        else if (t == 'C' || t == 'H' || t == 'N') {
            r[16]=(CHAR)t;
            saveroute();
        }
        else if (t == 'X') {
            done(RECORDCN);
        }
        else {
            prfmsg(INVALID);
            prfmsg(MAILTYPE);
        }
        return;
    case R_START:
    case R_END:
        if ((t=dctime(line)) == 0xFFFFU) {
            prfmsg(NOTHOURS);
            prfmsg(usrptr->substt == R_START ? STARTSHR : ENDSHR);
        }
        else if (usrptr->substt == R_START) {
            *(USHORT *)(r+23)=(USHORT)t;
            prfmsg(ENDSHR);
            usrptr->substt=R_END;
        }
        else {
            *(USHORT *)(r+25)=(USHORT)t;
            prfmsg(MAXCALLS);
            usrptr->substt=R_MAX;
        }
        return;
    case R_MAX:
        *(USHORT *)(r+19)=(USHORT)atoi(line);
        saveroute();
        return;
    default:
        command(line);
        return;
    }
    done(INVALID);                      /* a bad answer ends the dialog    */
}

static GBOOL
allowed(VOID)                           /* MASTER, or the editor's key     */
{
    CHAR key[KEYSIZ];

    if (usrptr->flags&MASTER) {
        return(TRUE);
    }
    dbsEditKey(key);
    return(*key != '\0' && haskey(key) == 1);
}

static GBOOL
dbsedit(VOID)                           /* the DachshBoard Edit module     */
{
    CHAR line[128];
    GBOOL stay=1;

    setmbk(dbsmb);
    rstrin();
    btuxnf(usrnum,0,19);                /* lists page themselves: no pause */
    stzcpy(line,input,sizeof(line));
    if (!allowed()) {
        prf(CLRWRN "\rThe DBSMail editor is for the Sysop.\r");
        stay=0;
    }
    else if (usrptr->substt == 0) {
        eds[usrnum].last[0]='\0';
        prfmsg(WELCANS);
        menu();
    }
    else if (usrptr->substt == CMD && eds[usrnum].absorb > 0
          && (*line == '\0' || sameas(line,"/"))) {
        eds[usrnum].absorb--;           /* the engine, after the FORM      */
    }
    else if (usrptr->substt == CMD && sameas(line,"X")) {
        stay=0;
    }
    else {
        eds[usrnum].absorb=0;
        entry(line);
    }
    outprf(usrnum);
    if (!stay) {
        rstrxf();                       /* the user's page pause again     */
    }
    rstmbk();
    return(stay);
}

static struct module editmod={
    "",
    NULL,
    dbsedit,
    dfsthn,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL
};

VOID
ini_editor(VOID)
{
    INT i;

    eds=(struct editor *)alczer(nterms*sizeof(struct editor));
    setmbk(dbsmb);
    for (i=0 ; i < FORMS ; i++) {
        formsiz=max(formsiz,fsdroom(DBSFORM1+i,formspec[i],0));
    }
    rstmbk();
    dclvda(max(formsiz,1600));          /* the answers go in vdatmp too    */
    pwdf=dfaOpen("DBSPNODE.DAT",PWDLEN,NULL);
    phonef=dfaOpen("DBSPHONE.DAT",PHONELEN,NULL);
    nodef=dfaOpen("DBSNODE.DAT",sizeof(struct dbsnoderec),NULL);
    routef=dfaOpen("DBSROUTE.DAT",ROUTELEN,NULL);
    feedf=dfaOpen("DBSAREAS.DAT",FEEDLEN,NULL);
    stzcpy(editmod.descrp,gmdnam("DBSEDIT.MDF"),MNMSIZ);
    editmod.lonrou=dbsLogon;
    editmod.mcurou=midnight_clean;      /* nightly auto-cleanup            */
    register_module(&editmod);
}
