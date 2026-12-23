/****************************************************************************
 *                                                                          *
 *   DBSMail - FidoNet mailer / tosser for Worldgroup               v2.10e  *
 *                                                                          *
 *   DBSFIND.H - the packets waiting in a folder                            *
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
   DBSFIND.H - the packets waiting in a folder, names as they were written
*/

#ifndef DBSFIND_H
#define DBSFIND_H

#include "dbstoss.h"

struct dbsfind {
    CHAR name[260];
    LONG size;
#ifdef __MSDOS__
    struct ffblk fb;
#else
    VOID *h;                            /* open search, NULL when done     */
#endif
};

/* dir ends in a backslash.  A search left before the end needs
   dbsEndQueued().
*/
INT dbsFirstQueued(struct dbsfind *f, const CHAR *dir);
INT dbsNextQueued(struct dbsfind *f);
VOID dbsEndQueued(struct dbsfind *f);

#endif
