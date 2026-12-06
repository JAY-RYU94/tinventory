import { startApp } from "./app";
import { mountWorkspace } from "./workspace";

startApp(mountWorkspace(document.getElementById("root")));
