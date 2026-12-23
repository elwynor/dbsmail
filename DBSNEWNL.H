/****************************************************************************
 *                                                                          *
 *   DBSMail - FidoNet mailer / tosser for Worldgroup               v2.10e  *
 *                                                                          *
 *   DBSNEWNL.H - full replacement nodelists that have arrived              *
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

/* DBSMail - FidoNet mailer / tosser for Worldgroup
   (C) Copyright DachshBoard Software
   DBSNEWNL.H - full replacement nodelists that have arrived
*/

#ifndef DBSNEWNL_H
#define DBSNEWNL_H

#include "DBSTYPES.H"
#include "DBSZIP.H"

#define DBS_NL_NONE    0                /* nothing to do                   */
#define DBS_NL_MOVED   1                /* out: the list now in place      */
#define DBS_NL_UNPACK  2                /* z is open on out: unpack it     */
#define DBS_NL_BAD     3                /* out: set aside, could not use   */
#define DBS_NL_PATH    128

/* base is the list's path and name without extension.  dir ("" or ending
   in a backslash) is searched for NAME.Znn and NAME.ZIP, and for NAME.nnn
   when plain is set.  aside takes files that are finished with.  An
   archive is unpacked into stage with dbsZipNext(), then handed to
   dbsNewListTake().
*/
INT dbsNewList(const CHAR *dir, const CHAR *base, INT plain,
               const CHAR *stage, const CHAR *aside, struct dbszip *z,
               CHAR *out);
INT dbsNewListTake(const CHAR *stage, const CHAR *base, const CHAR *aside,
                   CHAR *out);
VOID dbsSetAside(const CHAR *path, const CHAR *aside);

#endif
