(* A recipient that a lookup returned. The type is abstract: a string is not one,
   and [from_lookup] is the only way to get one. *)
type t

type kind = Iban | Email

val from_lookup : kind -> Binding.lookup_answer -> t list
val mem : string -> t list -> bool
