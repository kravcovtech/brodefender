import { auth } from "@/auth";

export async function GET() {
  const user = await auth();
  if (!user?.isAdmin) return new Response(null, { status: 403 });
  return Response.json({ users: 1 });
}
