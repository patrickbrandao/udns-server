import { TextAreaField, TextField } from "../ui/fields";

interface AuthorityFieldsProps {
  nameservers: string;
  contact: string;
  onNameservers: (value: string) => void;
  onContact: (value: string) => void;
  problem: (field: string) => string | undefined;
}

/** Name servers and contact, which every zone needs for its NS and SOA records. */
export function AuthorityFields({
  nameservers,
  contact,
  onNameservers,
  onContact,
  problem,
}: AuthorityFieldsProps) {
  return (
    <>
      <TextAreaField
        label="Name servers"
        placeholder={"ns1.example.net\nns2.example.net"}
        required
        value={nameservers}
        onChange={onNameservers}
        error={problem("nameservers")}
        hint="Full names, one per line. The first one is the primary in the SOA record."
      />
      <TextField
        code
        label="Contact"
        placeholder="hostmaster@example.net"
        required
        value={contact}
        onChange={onContact}
        error={problem("contact")}
        hint="Mailbox of who answers for the zone. It is public."
      />
    </>
  );
}
