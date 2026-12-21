/****************************************************************************
 *                                                                          *
 *   DBSMail - FidoNet mailer / tosser for Worldgroup               v2.10d  *
 *                                                                          *
 *   DBSCRT.H - the C library names, for V10 (Visual C) only            *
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

#ifndef DBSCRT_H
#define DBSCRT_H

/* The Borland compilers (WG2, WG 3.2) take the C library names as they are.
   Visual C (V10) deprecates them, so each one maps to its checked or
   underscore form, and the sources keep the one spelling.  Include this
   after the standard headers.  A destination must be an array: the size
   comes from sizeof, and a pointer fails to compile (division by zero).      */

#ifdef __BUILDV10MODULE
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <io.h>
#include <direct.h>
#include <share.h>

#define DBSSIZE(d) (sizeof(d)/(sizeof(d)!=sizeof(char *)))

#define sprintf(d,...)     sprintf_s(d,DBSSIZE(d),__VA_ARGS__)
#define strcpy(d,s)        strcpy_s(d,DBSSIZE(d),s)
#define strcat(d,s)        strcat_s(d,DBSSIZE(d),s)
#define fopen(n,m)         _fsopen(n,m,_SH_DENYNO)
#define unlink             _unlink
#define mkdir              _mkdir
#define filelength         _filelength
#define fileno             _fileno
#define strupr(s)          _strupr_s(s,strlen(s)+1)
#define strlwr(s)          _strlwr_s(s,strlen(s)+1)
#define sscanf             sscanf_s

#define DBSBUF(b)          b,(UINT)DBSSIZE(b)   /* %s: the buffer and its size */
#define DBSCHR(c)          c,1                  /* %c: the character and 1     */
#define DBSBUFN(b,n)       b,(UINT)(n)          /* %s into a pointer: its size */
#define DBSCOPY(d,s)       strcpy_s(d,strlen(s)+1,s)  /* a pointer, as long as s */
#define DBSSTRCPY(d,n,s)   strcpy_s(d,n,s)      /* a pointer: its size given   */
#define DBSSTRCAT(d,n,s)   strcat_s(d,n,s)
#else
#define DBSBUF(b)          b
#define DBSCHR(c)          c
#define DBSBUFN(b,n)       b
#define DBSCOPY(d,s)       strcpy(d,s)
#define DBSSTRCPY(d,n,s)   strcpy(d,s)
#define DBSSTRCAT(d,n,s)   strcat(d,s)
#endif

#include <stdarg.h>
int dbsputf(char *dst, const char *fmt, ...);
int dbsprintf(char *dst, unsigned room, const char *fmt, ...);
char *dbsncpy(char *dst, const char *src, unsigned n);  /* strncpy, as is   */

#endif
