import './styles/variables.css';
import './styles/global.css';
import './styles/app.css';
import { PwnAcademyApp } from './app';

const root = document.getElementById('app');
if (root) {
  const app = new PwnAcademyApp(root);
  void app.mount();
}
