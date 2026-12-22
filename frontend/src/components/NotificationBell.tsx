import React, { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Bell } from "lucide-react";
import { apiRequest } from "../api/client";
import { useAuth } from "../context/AuthContext";
import { time } from "../labels";

interface Note {
  id: string;
  kind: "REGISTRATION" | "LOW_TRUST";
  alert_id?: number;
  message: string;
  created_at: string;
}

/** Admin only: waiting requests and users whose trust fell below a minimum. */
export const NotificationBell: React.FC = () => {
  const { token, verifiedCount } = useAuth();
  const [items, setItems] = useState<Note[]>([]);
  const [open, setOpen] = useState(false);

  const load = useCallback(async () => {
    try {
      const res = await apiRequest<{ items: Note[] }>("/api/admin/notifications", { token });
      setItems(res.items);
    } catch {
      // sign-in problems are handled elsewhere
    }
  }, [token]);

  useEffect(() => {
    load();
    const timer = setInterval(load, 10000);
    return () => clearInterval(timer);
  }, [load, verifiedCount]);

  const dismiss = async (alertId: number) => {
    await apiRequest(`/api/admin/alerts/${alertId}/resolve`, { method: "POST", token });
    load();
  };

  return (
    <div className="relative">
      <button onClick={() => setOpen((v) => !v)} aria-label="Notifications" className="relative p-2 rounded-lg border border-slate-700">
        <Bell className="w-4 h-4" />
        {items.length > 0 && (
          <span className="absolute -top-1.5 -right-1.5 min-w-[18px] h-[18px] px-1 rounded-full bg-[#dc2626] text-[#ffffff] text-[10px] font-bold flex items-center justify-center">
            {items.length}
          </span>
        )}
      </button>
      {open && (
        <div className="absolute right-0 mt-2 w-80 max-h-96 overflow-y-auto rounded-xl border border-slate-700 bg-slate-950 shadow-xl z-30">
          {items.length === 0 && <p className="p-4 text-xs text-slate-500">No notifications.</p>}
          {items.map((n) => (
            <div key={n.id} className="p-3 border-b border-slate-800 text-xs space-y-1">
              <p className={n.kind === "LOW_TRUST" ? "text-[#dc2626] font-semibold" : "text-slate-200"}>{n.message}</p>
              <div className="flex justify-between text-slate-500">
                <span>{time(n.created_at)}</span>
                {n.alert_id ? (
                  <button onClick={() => dismiss(n.alert_id!)} className="underline">Mark as seen</button>
                ) : (
                  <Link to="/admin" onClick={() => setOpen(false)} className="underline">Review</Link>
                )}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};
