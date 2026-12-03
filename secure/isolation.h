#ifndef ISOLATION_H
#define ISOLATION_H

/* Configure every hardware layer that separates the two worlds:
 * fault enables, MPCs, IDAU NSC config and the SAU. Call once, before
 * the Non-secure image runs. */
void isolation_init(void);

#endif
