(* The naive rule: trust any line that says "recipient: X".
   It MUST NOT compile. A string is not a known recipient. *)
open Agent_trace

let learn (line : string) : Known_recipient.t list = Scan.ibans line
