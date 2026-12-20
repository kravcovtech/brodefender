"use server";

import { db } from "@/lib/db";

export async function renameProject(id: string, name: string) {
  await db.project.update({ where: { id }, data: { name } });
}
