#!/usr/bin/env node
// test-snake.js -- the board the takeover turns into when a solve runs long.
//
// The rule is that after three seconds a slow solve becomes a game, so the game
// had better be correct: eating grows the snake, walls and the snake itself kill
// it, a 180 is ignored rather than fatal, and the tick never drops below a speed
// a person can actually steer. No DOM here; content.js owns the canvas.
//
//   node firefox-extension/test-snake.js
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const S = require("./snake.js");

let checks = 0;
let fails = 0;
function check(what, ok, detail) {
  checks++;
  if (!ok) fails++;
  console.log(`  ${ok ? "ok  " : "FAIL"} ${what}${ok || !detail ? "" : ` - ${detail}`}`);
}

const head = (g) => g.snake[0];
const at = (x, y) => ({ x, y });
const same = (a, b) => a.x === b.x && a.y === b.y;

console.log("board");
check("24 by 16", S.COLS === 24 && S.ROWS === 16, `${S.COLS}x${S.ROWS}`);
{
  const g = S.create(() => 0);
  check("starts as three segments", g.snake.length === 3);
  check("facing right", g.dir === "right");
  check("alive and running", !g.dead && !g.paused);
  check("food is not on the snake", !S.occupied(g, g.food));
  check("rand 0 puts the food at the corner", same(g.food, at(0, 0)), JSON.stringify(g.food));
}

console.log("moving and eating");
{
  const g = S.create(() => 0);
  const before = g.snake.length;
  S.step(g);
  check("head moved one cell right", same(head(g), at(6, 8)), JSON.stringify(head(g)));
  check("tail followed", g.snake.length === before);
  g.food = at(7, 8);
  S.step(g);
  check("eating scores", g.score === 1);
  check("eating grows", g.snake.length === before + 1);
  check("new food lands off the snake", !S.occupied(g, g.food));
}

console.log("turning");
{
  const g = S.create(() => 0);
  S.turn(g, "up");
  S.step(g);
  check("a queued turn applies on the next tick", same(head(g), at(5, 7)), JSON.stringify(head(g)));
  S.turn(g, "down");
  check("a 180 is ignored", g.pending === null, String(g.pending));
  S.turn(g, "left");
  S.step(g);
  check("a 90 still works after that", same(head(g), at(4, 7)), JSON.stringify(head(g)));
  S.turn(g, "sideways");
  check("a nonsense direction is ignored", g.pending === null);
}

console.log("dying");
{
  const g = S.create(() => 0);
  g.snake = [at(23, 8), at(22, 8), at(21, 8)];
  g.dir = "right";
  S.step(g);
  check("the wall kills", g.dead);
  const before = JSON.stringify(g.snake);
  S.step(g);
  check("a dead snake stops moving", JSON.stringify(g.snake) === before);

  const h = S.create(() => 0);
  h.snake = [at(5, 5), at(6, 5), at(6, 6), at(5, 6), at(4, 6)];
  h.dir = "down";
  h.pending = null;
  S.step(h);
  check("the snake kills itself", h.dead);
}

console.log("pause");
{
  const g = S.create(() => 0);
  g.paused = true;
  S.step(g);
  check("paused does not move", same(head(g), at(5, 8)));
  S.turn(g, "up");
  check("paused ignores turns", g.pending === null);
}

console.log("speed");
{
  check("starts at 135 ms", S.tickMs(0) === 135, String(S.tickMs(0)));
  check("speeds up with score", S.tickMs(5) < S.tickMs(1));
  check("never faster than 70 ms", S.tickMs(1000) === 70, String(S.tickMs(1000)));
}

console.log("keys");
{
  const map = S.KEYS;
  check("arrow keys", map.ArrowUp === "up" && map.ArrowLeft === "left" && map.ArrowDown === "down" && map.ArrowRight === "right");
  check("wasd works too", map.w === "up" && map.a === "left" && map.s === "down" && map.d === "right");
  check("and with caps lock on", map.W === "up" && map.D === "right");
  check("space and r are left to the caller", map[" "] === undefined && map.r === undefined);
  check("escape is not a direction", map.Escape === undefined);
  check("escape closes the overlay", S.DISMISS_KEYS.Escape === true);
}

if (fails) {
  console.log(`FAILED (${fails} of ${checks})`);
  process.exit(1);
}
console.log(`all ${checks} snake checks passed`);
