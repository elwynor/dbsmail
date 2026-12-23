/****************************************************************************
 *                                                                          *
 *   DBSMail - FidoNet mailer / tosser for Worldgroup               v2.10e  *
 *                                                                          *
 *   DBSCRT.C - C library calls that need the room they write to       *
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
#include "DBSTYPES.H"
#include "DBSCRT.H"

char *                                  /* strncpy: copy, pad with NULs to n */
dbsncpy(char *dst, const char *src, unsigned n)
{
    unsigned i;

    for (i=0 ; i < n && src[i] != '\0' ; i++) {
        dst[i]=src[i];
    }
    for ( ; i < n ; i++) {
        dst[i]='\0';
    }
    return(dst);
}

INT                                     /* sprintf with the room it may use */
dbsprintf(CHAR *dst, UINT room, const CHAR *fmt, ...)
{
    va_list ap;
    INT n;

    va_start(ap,fmt);
#ifdef __BUILDV10MODULE
    n=vsprintf_s(dst,room,fmt,ap);
#else
    (void)room;
    n=vsprintf(dst,fmt,ap);
#endif
    va_end(ap);
    return(n);
}

INT                                     /* sprintf, to room the caller owns */
dbsputf(CHAR *dst, const CHAR *fmt, ...)
{
    va_list ap;
    INT n;

#ifdef __BUILDV10MODULE
    va_start(ap,fmt);
    n=_vscprintf(fmt,ap);
    va_end(ap);
    va_start(ap,fmt);
    n=vsprintf_s(dst,(size_t)n+1,fmt,ap);
    va_end(ap);
#else
    va_start(ap,fmt);
    n=vsprintf(dst,fmt,ap);
    va_end(ap);
#endif
    return(n);
}
