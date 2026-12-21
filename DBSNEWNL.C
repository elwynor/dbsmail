/****************************************************************************
 *                                                                          *
 *   DBSMail - FidoNet mailer / tosser for Worldgroup               v2.10d  *
 *                                                                          *
 *   DBSNEWNL.C - full replacement nodelists that have arrived              *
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

/* Networks that send no nodediffs send the whole list, usually zipped.
   It is put beside the list in use, where the newest one is compiled.
   Nothing is deleted: what is replaced or used up goes to the aside folder.
*/

#ifndef DBS_HOST
#include "gcomm.h"
#endif
#include <ctype.h>
#include <stdio.h>
#include <string.h>
#ifdef _MSC_VER
#include <direct.h>
#endif
#include "DBSNEWNL.H"
#include "DBSFIND.H"
#include "DBSCRT.H"

static const CHAR *
leaf(const CHAR *path)                  /* what follows the folder         */
{
    const CHAR *p=strrchr(path,'\\');

    if (p == NULL) {
        p=strrchr(path,':');
    }
    return(p == NULL ? path : p+1);
}

static INT
same(const CHAR *a,const CHAR *b,size_t n) /* n characters, any case       */
{
    while (n-- != 0) {
        if (toupper((UCHAR)*a) != toupper((UCHAR)*b)) {
            return(0);
        }
        if (*a == '\0') {
            break;
        }
        a++;
        b++;
    }
    return(1);
}

static INT                              /* "stem.ext": the ext, else NULL  */
extof(const CHAR *name,const CHAR *stem,const CHAR **ext)
{
    size_t n=strlen(stem);

    if (!same(name,stem,n) || name[n] != '.') {
        return(0);
    }
    *ext=name+n+1;
    return(1);
}

static INT
daynumber(const CHAR *e)
{
    return(isdigit((UCHAR)e[0]) && isdigit((UCHAR)e[1])
        && isdigit((UCHAR)e[2]) && e[3] == '\0');
}

static INT
zipped(const CHAR *e)                   /* Znn or ZIP                      */
{
    return(strlen(e) == 3 && toupper((UCHAR)e[0]) == 'Z'
        && ((isdigit((UCHAR)e[1]) && isdigit((UCHAR)e[2]))
         || (toupper((UCHAR)e[1]) == 'I' && toupper((UCHAR)e[2]) == 'P')));
}

VOID
dbsSetAside(const CHAR *path,const CHAR *aside)
{
    CHAR to[DBS_NL_PATH];
    INT i;

    mkdir(aside);
    sprintf(to,"%.90s\\%.12s",aside,leaf(path));
    for (i=0 ; rename(path,to) != 0 && i < 100 ; i++) {
        sprintf(to,"%.90s\\%d_%.9s",aside,i,leaf(path));
    }
}

static INT                              /* put a list beside the one used  */
place(const CHAR *path,const CHAR *base,const CHAR *aside,CHAR *out)
{
    FILE *f;

    dbsprintf(out,(size_t)(leaf(base)-base)+13,"%.*s%.12s",
              (int)(leaf(base)-base),base,leaf(path));
    if (same(out,path,DBS_NL_PATH)) {
        return(DBS_NL_NONE);
    }
    if ((f=fopen(out,"rb")) != NULL) {  /* the same day number again       */
        fclose(f);
        dbsSetAside(out,aside);
    }
    if (rename(path,out) != 0) {
        DBSSTRCPY(out,strlen(path)+1,path);
        dbsSetAside(path,aside);
        return(DBS_NL_BAD);
    }
    return(DBS_NL_MOVED);
}

static VOID
empty(const CHAR *stage)                /* our own work folder             */
{
    static struct dbsfind q;
    CHAR path[DBS_NL_PATH];
    INT found;

    for (found=dbsFirstQueued(&q,stage) ; found ; found=dbsNextQueued(&q)) {
        sprintf(path,"%.90s%.30s",stage,q.name);
        remove(path);
    }
}

INT
dbsNewList(const CHAR *dir,const CHAR *base,INT plain,const CHAR *stage,
           const CHAR *aside,struct dbszip *z,CHAR *out)
{
    static struct dbsfind q;
    CHAR path[DBS_NL_PATH], folder[DBS_NL_PATH];
    const CHAR *stem=leaf(base), *ext;
    INT found, rc=DBS_NL_NONE;

    for (found=dbsFirstQueued(&q,dir) ; found ; found=dbsNextQueued(&q)) {
        if (!extof(q.name,stem,&ext)) {
            continue;
        }
        sprintf(path,"%.90s%.12s",dir,q.name);
        if (zipped(ext)) {
            DBSSTRCPY(out,strlen(path)+1,path);
            if (!dbsZipOpen(z,path)) {
                dbsSetAside(path,aside);
                rc=DBS_NL_BAD;
                break;
            }
            z->stem=stem;
            sprintf(folder,"%.90s",stage);
            folder[strlen(folder)-1]='\0';
            mkdir(folder);
            empty(stage);
            rc=DBS_NL_UNPACK;
            break;
        }
        if (plain && daynumber(ext)
         && (rc=place(path,base,aside,out)) != DBS_NL_NONE) {
            break;
        }
    }
    dbsEndQueued(&q);
    return(rc);
}

INT
dbsNewListTake(const CHAR *stage,const CHAR *base,const CHAR *aside,CHAR *out)
{
    static struct dbsfind q;
    CHAR path[DBS_NL_PATH];
    const CHAR *ext;
    INT found, rc=DBS_NL_NONE;

    for (found=dbsFirstQueued(&q,stage) ; found ; found=dbsNextQueued(&q)) {
        if (extof(q.name,leaf(base),&ext) && daynumber(ext)) {
            sprintf(path,"%.90s%.12s",stage,q.name);
            rc=place(path,base,aside,out);
            break;
        }
    }
    dbsEndQueued(&q);
    return(rc);
}
