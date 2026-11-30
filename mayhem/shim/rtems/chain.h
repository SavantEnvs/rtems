/* Host shim for the subset of <rtems/chain.h> RFS uses: an intrusive doubly-linked list with
 * head/tail sentinels and the RTEMS semantics (get on an empty chain returns NULL). */
#ifndef MAYHEM_SHIM_RTEMS_CHAIN_H
#define MAYHEM_SHIM_RTEMS_CHAIN_H
#include <stdbool.h>
#include <stddef.h>

typedef struct rtems_chain_node {
  struct rtems_chain_node *next;
  struct rtems_chain_node *previous;
} rtems_chain_node;

typedef struct {
  rtems_chain_node head;
  rtems_chain_node tail;
} rtems_chain_control;

static inline void rtems_chain_initialize_empty(rtems_chain_control *c)
{
  c->head.next = &c->tail;
  c->head.previous = NULL;
  c->tail.next = NULL;
  c->tail.previous = &c->head;
}
static inline rtems_chain_node *rtems_chain_first(rtems_chain_control *c) { return c->head.next; }
static inline rtems_chain_node *rtems_chain_last(rtems_chain_control *c) { return c->tail.previous; }
static inline rtems_chain_node *rtems_chain_next(rtems_chain_node *n) { return n->next; }
static inline rtems_chain_node *rtems_chain_previous(rtems_chain_node *n) { return n->previous; }
static inline bool rtems_chain_is_head(const rtems_chain_control *c, const rtems_chain_node *n)
{
  return n == &c->head;
}
static inline bool rtems_chain_is_tail(const rtems_chain_control *c, const rtems_chain_node *n)
{
  return n == &c->tail;
}
static inline bool rtems_chain_is_empty(const rtems_chain_control *c)
{
  return c->head.next == &c->tail;
}
static inline void rtems_chain_set_off_chain(rtems_chain_node *n)
{
  n->next = NULL;
  n->previous = NULL;
}
static inline void rtems_chain_extract_unprotected(rtems_chain_node *n)
{
  n->next->previous = n->previous;
  n->previous->next = n->next;
}
static inline void rtems_chain_append_unprotected(rtems_chain_control *c, rtems_chain_node *n)
{
  rtems_chain_node *old_last = c->tail.previous;
  n->next = &c->tail;
  n->previous = old_last;
  old_last->next = n;
  c->tail.previous = n;
}
static inline rtems_chain_node *rtems_chain_get_unprotected(rtems_chain_control *c)
{
  rtems_chain_node *n;
  if (rtems_chain_is_empty(c))
    return NULL;
  n = c->head.next;
  rtems_chain_extract_unprotected(n);
  return n;
}
#endif
