import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import App from "./App";
import Activity from "./pages/Activity";
import Facts from "./pages/Facts";
import Findings from "./pages/Findings";
import MapPage from "./pages/Map";
import Reports from "./pages/Reports";
import Overview from "./pages/Overview";
import ProjectPicker from "./pages/ProjectPicker";
import Settings from "./pages/Settings";
import Surface from "./pages/Surface";
import Stats from "./pages/Stats";
import Traffic from "./pages/Traffic";
import "./styles.css";

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <BrowserRouter>
      <Routes>
        <Route path="/" element={<ProjectPicker />} />
        <Route path="/p/:project" element={<App />}>
          <Route index element={<Overview />} />
          <Route path="overview" element={<Overview />} />
          <Route path="surface" element={<Surface />} />
          <Route path="facts" element={<Facts />} />
          <Route path="findings" element={<Findings />} />
          <Route path="map" element={<MapPage />} />
          <Route path="traffic" element={<Traffic />} />
          <Route path="activity" element={<Activity />} />
          <Route path="stats" element={<Stats />} />
          <Route path="reports" element={<Reports />} />
          <Route path="settings" element={<Settings />} />
        </Route>
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </BrowserRouter>
  </StrictMode>,
);
