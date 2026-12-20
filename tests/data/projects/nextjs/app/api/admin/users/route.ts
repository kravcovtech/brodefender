import { db } from "@/lib/db";

export async function DELETE(request: Request) {
  const { id } = await request.json();
  await db.user.delete({ where: { id } });
  return Response.json({ ok: true });
}
