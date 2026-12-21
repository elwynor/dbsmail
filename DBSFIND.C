/****************************************************************************
 *                                                                          *
 *   DBSMail - FidoNet mailer / tosser for Worldgroup               v2.10d  *
 *                                                                          *
 *   DBSFIND.C - the packets waiting in a folder                            *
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

/* Packet names use the upper half of the OEM character set.  Worldgroup
   makes files in that set, but its directory search can hand the names
   back through the ANSI set, which loses characters.  On Win32 the names
   are therefore read as Unicode and turned back into the bytes written.
*/

#ifndef DBS_HOST
#include "gcomm.h"
#endif
#ifndef __MSDOS__
#undef FAR
#define _OLE2_H_
#include <windows.h>
#undef FAR
#define FAR
#endif
#include <stdio.h>
#include <string.h>
#include "dbsfind.h"
#include "DBSCRT.H"

#ifdef __MSDOS__

static VOID
found(struct dbsfind *f)
{
    strcpy(f->name,f->fb.ff_name);
    f->size=f->fb.ff_fsize;
}

INT
dbsFirstQueued(struct dbsfind *f,const CHAR *dir)
{
    CHAR spec[128];

    sprintf(spec,"%.100s*.*",dir);
    if (!fnd1st(&f->fb,spec,0)) {
        return(0);
    }
    found(f);
    return(1);
}

INT
dbsNextQueued(struct dbsfind *f)
{
    if (!fndnxt(&f->fb)) {
        return(0);
    }
    found(f);
    return(1);
}

VOID
dbsEndQueued(struct dbsfind *f)
{
    (VOID)f;
}

#else

#ifndef WC_NO_BEST_FIT_CHARS
#define WC_NO_BEST_FIT_CHARS 0x00000400
#endif

static INT                              /* FALSE if the set cannot hold it */
narrow(UINT set,const WCHAR *w,CHAR *out,INT size)
{
    BOOL lost=FALSE;

    return(WideCharToMultiByte(set,WC_NO_BEST_FIT_CHARS,w,-1,out,size,
                               NULL,&lost) != 0 && !lost);
}

static INT                              /* take w, or skip it              */
take(struct dbsfind *f,const WIN32_FIND_DATAW *w)
{
    if (w->dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_HIDDEN
                             |FILE_ATTRIBUTE_SYSTEM)) {
        return(0);
    }
    if (!narrow(CP_OEMCP,w->cFileName,f->name,sizeof(f->name))
     && !narrow(CP_ACP,w->cFileName,f->name,sizeof(f->name))) {
        return(0);
    }
    f->size=(LONG)w->nFileSizeLow;
    return(1);
}

INT
dbsNextQueued(struct dbsfind *f)
{
    WIN32_FIND_DATAW w;

    while (f->h != NULL && FindNextFileW((HANDLE)f->h,&w)) {
        if (take(f,&w)) {
            return(1);
        }
    }
    dbsEndQueued(f);
    return(0);
}

INT
dbsFirstQueued(struct dbsfind *f,const CHAR *dir)
{
    CHAR spec[260];
    WCHAR wspec[260];
    WIN32_FIND_DATAW w;
    HANDLE h;

    f->h=NULL;
    sprintf(spec,"%.250s*.*",dir);
    if (!MultiByteToWideChar(AreFileApisANSI() ? CP_ACP : CP_OEMCP,0,spec,-1,
                             wspec,260)
     || (h=FindFirstFileW(wspec,&w)) == INVALID_HANDLE_VALUE) {
        return(0);
    }
    f->h=(VOID *)h;
    return(take(f,&w) ? 1 : dbsNextQueued(f));
}

VOID
dbsEndQueued(struct dbsfind *f)
{
    if (f->h != NULL) {
        FindClose((HANDLE)f->h);
        f->h=NULL;
    }
}

#endif
