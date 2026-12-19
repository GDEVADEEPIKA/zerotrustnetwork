import React from "react";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { AuthProvider, useAuth } from "./context/AuthContext";
import { ConsoleLayout } from "./components/ConsoleLayout";
import { LoginPage } from "./pages/LoginPage";
import { UserDashboardPage } from "./pages/UserDashboardPage";
import { ResourcesPage } from "./pages/ResourcesPage";
import { AdminDashboardPage } from "./pages/AdminDashboardPage";
import { AdminManagePage } from "./pages/AdminManagePage";
import { AuditLogsPage } from "./pages/AuditLogsPage";
import { SimulationPage } from "./pages/SimulationPage";
import { NetworkOperationsPage } from "./pages/NetworkOperationsPage";
import { TrafficFlowsPage } from "./pages/TrafficFlowsPage";
import { ProcessesNetworkPage } from "./pages/ProcessesNetworkPage";
import { IpFirewallPage } from "./pages/IpFirewallPage";
import { TopologyPage } from "./pages/TopologyPage";

const ProtectedRoute: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { token } = useAuth();
  if (!token) return <Navigate to="/login" replace />;
  return <>{children}</>;
};

const AdminRoute: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { token, user } = useAuth();
  if (!token) return <Navigate to="/login" replace />;
  if (user && user.role !== "admin") return <Navigate to="/dashboard" replace />;
  return <>{children}</>;
};

export const App: React.FC = () => {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Routes>
          <Route path="/login" element={<LoginPage />} />
          <Route
            element={
              <ProtectedRoute>
                <ConsoleLayout />
              </ProtectedRoute>
            }
          >
            <Route path="/dashboard" element={<UserDashboardPage />} />
            <Route path="/resources" element={<ResourcesPage />} />

            {/* Network & SOC Operations */}
            <Route
              path="/network"
              element={
                <AdminRoute>
                  <NetworkOperationsPage />
                </AdminRoute>
              }
            />
            <Route
              path="/network/flows"
              element={
                <AdminRoute>
                  <TrafficFlowsPage />
                </AdminRoute>
              }
            />
            <Route
              path="/network/processes"
              element={
                <AdminRoute>
                  <ProcessesNetworkPage />
                </AdminRoute>
              }
            />
            <Route
              path="/network/firewall"
              element={
                <AdminRoute>
                  <IpFirewallPage />
                </AdminRoute>
              }
            />
            <Route
              path="/network/topology"
              element={
                <AdminRoute>
                  <TopologyPage />
                </AdminRoute>
              }
            />

            {/* Governance & Simulation */}
            <Route
              path="/admin"
              element={
                <AdminRoute>
                  <AdminDashboardPage />
                </AdminRoute>
              }
            />
            <Route
              path="/admin/manage"
              element={
                <AdminRoute>
                  <AdminManagePage />
                </AdminRoute>
              }
            />
            <Route
              path="/admin/audit"
              element={
                <AdminRoute>
                  <AuditLogsPage />
                </AdminRoute>
              }
            />
            <Route
              path="/simulation"
              element={
                <AdminRoute>
                  <SimulationPage />
                </AdminRoute>
              }
            />
          </Route>
          <Route path="*" element={<Navigate to="/dashboard" replace />} />
        </Routes>
      </BrowserRouter>
    </AuthProvider>
  );
};

export default App;
