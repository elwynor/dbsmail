/*****************************************************************************
 *                                                                          *
 *   DBSMail - FidoNet mailer / tosser for Worldgroup               v2.10d  *
 *                                                                          *
 *   DBSRAR.H - RAR archives (Major BBS V10 only)                           *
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

#ifndef DBSRAR_H
#define DBSRAR_H

#include "DBSTYPES.H"

/* DBSRAR.C reads the archive: headers, member names, CRCs, stored members.
   The compressed formats are decoded by one unit each.  A packed member is
   read into memory whole (a packet is never larger than DBS_ZMAXOUT) and
   unpacked into a buffer of the size the header gives.

   Every decoder works the same way:
     New    makes the state (NULL if memory is short or the window is
            larger than maxwin allows);
     Run    unpacks inlen bytes from in into out, which holds exactly outlen
            bytes, and returns 1, or 0 for data that does not decode.  With
            solid 0 the window starts empty; with solid 1 it carries on from
            the last member, so members must be run in archive order;
     Free   gives the state back (NULL is fine).
   A decoder never touches files, never calls the engine and never needs
   more than maxwin bytes of window.
*/

/* RAR 2.x: unpack version 20 and 26 */
VOID *dbsRar20New(ULONG maxwin);
INT dbsRar20Run(VOID *st, const UCHAR *in, ULONG inlen,
                UCHAR *out, ULONG outlen, INT solid);
VOID dbsRar20Free(VOID *st);

/* RAR 3.x and 4.x: unpack version 29 (LZ, PPMd, filters) */
VOID *dbsRar29New(ULONG maxwin);
INT dbsRar29Run(VOID *st, const UCHAR *in, ULONG inlen,
                UCHAR *out, ULONG outlen, INT solid);
VOID dbsRar29Free(VOID *st);

/* RAR 5.x: unpack version 50 (and the "version 70" flag of RAR 7).  The
   dictionary size comes from the member header: dictbytes. */
VOID *dbsRar50New(ULONG dictbytes, ULONG maxwin);
INT dbsRar50Run(VOID *st, const UCHAR *in, ULONG inlen,
                UCHAR *out, ULONG outlen, INT solid);
VOID dbsRar50Free(VOID *st);

#endif
