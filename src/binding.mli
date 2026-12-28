(* Call-answer binding: a tool result is matched to the call it answers by call id. *)

(* The calls that still wait for a result. *)
type t

(* A tool result that was matched to a call of a lookup tool.
   Only [answer] makes one. *)
type lookup_answer

val empty : t
val issue : t -> Trace.call list -> t

(* A result with no id, an unknown id or a used id matches nothing. *)
val answer : t -> call_id:string option -> text:string -> t * lookup_answer option

val is_lookup : string -> bool
val text : lookup_answer -> string
