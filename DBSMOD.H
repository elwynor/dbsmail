/****************************************************************************
 *                                                                          *
 *   DBSMail - FidoNet mailer / tosser for Worldgroup               v2.10e  *
 *                                                                          *
 *   DBSMOD.H - shared between the module's source files                    *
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

#ifndef __DBSMOD_H
#define __DBSMOD_H

#define VERSION   "2.10e"

#define CLRCMD    "\x1b[0;1;36m"       /* editor colours: commands        */
#define CLRSET    "\x1b[0;1;33m"       /* settings                        */
#define CLRTXT    "\x1b[0;1;37m"       /* instructions, results           */
#define CLRWRN    "\x1b[0;1;31m"       /* warnings, refusals              */
#define NZONES     10

extern CHAR *inbound, *outbound, *outpkts;
extern CHAR passdir[];
extern struct dbsnode ouradr[];
extern INT nouradr;
extern HMCVFILE dbsmb;

VOID writetolog(const CHAR *who,const CHAR *what);
ULONG dbsSerial(VOID);
VOID dbsLinkPassword(const struct dbsnode *adr,CHAR *pw); /* 11 bytes */
VOID dbsLineInit(VOID);
VOID dbsCallInit(VOID);
VOID dbsNodeInit(VOID);

/* whom to call (DBSPOLL.C)                                                */
#define CALL_MAIL    1                  /* mail waiting, and the hour fits */
#define CALL_POLL    2                  /* a requested or scheduled poll   */
VOID dbsPollInit(VOID);

/* settings made online (DBSSET.C)                                         */
#define SETNSZ      40
#define SETVSZ      88
VOID dbsSetInit(VOID);
GBOOL dbsSetGet(const CHAR *name,CHAR *value);
GBOOL dbsSetPut(const CHAR *name,const CHAR *value);
GBOOL dbsSetNext(const CHAR *start,CHAR *name,CHAR *value);
const CHAR *dbsOpt(INT num);
VOID dbsSpeed(GBOOL idle,LONG ms);      /* tossing time per second         */
INT dbsOptSet(const CHAR *name,CHAR *value);
VOID dbsOptList(FILE *f,const CHAR *start);
GBOOL dbsOptValue(const CHAR *name,CHAR *value);
INT dbsOptCheck(const CHAR *name,CHAR *value);
VOID dbsEditKey(CHAR *key);
VOID dbsReload(VOID);
VOID dbsPollReload(VOID);

/* for the Sysop editor (DBSEDIT.C)                                        */
struct dbspollrec;
VOID ini_editor(VOID);
const CHAR *dbsLogName(VOID);

/* trace logging: the bits of LOGLVL (two=0) and LOGLVL2 (two=1)           */
VOID dbsTrace(INT two,USHORT bit,const CHAR *who,const CHAR *what);
GBOOL dbsTracing(INT two,USHORT bit);
VOID dbsSetLevel(INT two,INT value);    /* CHEAT 1 and 2                   */
INT dbsRescan(VOID);
INT dbsAllowBuild(VOID);

/* file requests and hatching (DBSFILE.C)                                  */
VOID dbsFileInit(VOID);
INT dbsRequest(const CHAR *req,const CHAR *list,const CHAR *who);
GBOOL dbsSendRequest(const CHAR *uid,const struct dbsnode *to,
                 const CHAR *text);
INT dbsHatch(const CHAR *uid,const CHAR *text,const CHAR *file,
          const CHAR *attname);
GBOOL dbsFolderSet(const CHAR *path,const CHAR *pw,GBOOL add);
VOID dbsFolderList(FILE *f);

/* file echoes (DBSTIN.C)                                                  */
VOID dbsTicInit(VOID);
VOID dbsTicScan(VOID);
GBOOL dbsFileLibs(VOID);
GBOOL dbsTicSet(const CHAR *area,const CHAR *lib,const CHAR *app,
             const CHAR *pw);
VOID dbsTicList(FILE *f);

/* netmail dropped as *.MSG files (DBSFILE.C, DBSMAIL.C)                   */
struct dbsstored;
GBOOL dbsPostStored(const struct dbsstored *m,const CHAR *text);
VOID dbsMsgScan(VOID);
struct dbsmhs;
GBOOL makepktfrommhs(const struct dbsmhs *h,const CHAR *att);
VOID exportnetmail(VOID);

/* modem calls (DBSLINE.C) and what they need */
GBOOL dbsCrashWaiting(const struct dbsnode *node,GBOOL done);
GBOOL dbsPollAt(INT i,struct dbsnode *node);
GBOOL dbsNodePhone(const struct dbsnode *node,CHAR *phone,INT size);
VOID dbsPhoneEdit(const CHAR *number,CHAR *dial,INT size);
VOID EXPORT dbsDialOn(INT unum,const struct dbsnode *node,const CHAR *number);

GBOOL dbsmailhello(VOID);

/* daily upkeep (DBSKEEP.C)                                                */
INT dbsAliasBuild(VOID);
VOID midnight_clean(VOID);
GBOOL dbsLogon(VOID);
VOID dbsKeepInit(VOID);
VOID dbsListForums(FILE *f);
VOID displayzones(FILE *f,const CHAR *format);
VOID dbsPollActive(FILE *f,const CHAR *format);
GBOOL dbsPollQueued(const struct dbsnode *node);
GBOOL dbsPollRemove(const struct dbsnode *node); /* NULL: all of them   */
INT dbsPollQueueList(FILE *f,const CHAR *format);
GBOOL dbsPollFileAdd(const struct dbspollrec *p);
GBOOL dbsPollFileDelete(INT number);
VOID dbsPollFileList(FILE *f);
VOID dbsstatusprint(FILE *f,const CHAR *detail,const CHAR *total);
VOID dbsCallStatus(FILE *f,const CHAR *line);
VOID dbsCallSoonAll(VOID);
VOID dbsCfgList(FILE *f);
/* replace or add (entry) or remove (NULL) a calling setting: word is the
   first word of the line, or NULL for a system's own line                 */
GBOOL dbsCfgChange(const CHAR *word,const struct dbsnode *node,
               const CHAR *entry);
VOID addpoll(const struct dbsnode *node,INT tries);
VOID dbsPollByHand(const struct dbsnode *node);
GBOOL dbsTakeBadPw(VOID);               /* BADPASS ACCEPT                  */
INT dbsCallReason(const struct dbsnode *node,INT *limit);
VOID dbsCallResult(const struct dbsnode *node,GBOOL good);
ULONG dbsAutoPoll(VOID);
GBOOL dbsCanCall(const struct dbsnode *node);
VOID dbsCallSoon(const struct dbsnode *node);
/* the flavor set by the routes for this system, 0 if none (DBSMAIL.C)     */
INT dbsRouteFlavor(const struct dbsnode *hop,UINT *start,UINT *end,
               INT *max);
VOID dbsCrash(const struct dbsnode *hop);
GBOOL dbsInsecureOk(const struct dbsnode *node); /* allowed unprotected   */

/* shared by incoming and outgoing sessions (DBSLINE.C)                    */
VOID dbsRxName(const CHAR *from,CHAR *name); /* name: 13 bytes  */
GBOOL dbsRxSave(const CHAR *dir,const CHAR *temp,const CHAR *name,CHAR *path);
/* A system's waiting mail belongs to one session at a time.  owner is any
   pointer unique to the session; give it all back with dbsQueueFree().    */
VOID dbsQueueNode(const VOID *owner,const struct dbsnode *node,CHAR *list,
              struct dbsqfile *q,INT *nq);
GBOOL isonline(const struct dbsnode *node);
VOID dbsQueueFree(const VOID *owner);

#endif
