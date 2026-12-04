// snake.js — the 3-second fallback for a slow solve.
//
// A native solve is usually over before the mascot finishes decoding, so this is
// for the slow ones: a high difficulty, a CPU-only machine, a GPU that went to
// sleep, a host that is restarting. The page turns into snake instead of a
// progress bar that is not moving.
//
// Pure logic and no DOM, so test-snake.js can play it without a browser; the
// canvas and the keys live in content.js.
(function (root) {
  "use strict";

  const COLS = 24;
  const ROWS = 16;
  const DELTA = {
    up: { x: 0, y: -1 }, down: { x: 0, y: 1 },
    left: { x: -1, y: 0 }, right: { x: 1, y: 0 },
  };
  const OPPOSITE = { up: "down", down: "up", left: "right", right: "left" };
  const KEYS = {
    ArrowUp: "up", ArrowDown: "down", ArrowLeft: "left", ArrowRight: "right",
    w: "up", s: "down", a: "left", d: "right",
    W: "up", S: "down", A: "left", D: "right",
  };
  // Escape dismisses the overlay while the solve keeps running; it is a
  // content.js action, not a board move, so it is kept out of KEYS.
  const DISMISS_KEYS = { Escape: true };

  /** A fresh board: snake of three facing right, food somewhere legal. */
  function create(rand) {
    const g = {
      cols: COLS,
      rows: ROWS,
      snake: [{ x: 5, y: 8 }, { x: 4, y: 8 }, { x: 3, y: 8 }],
      dir: "right",
      pending: null,
      food: { x: 0, y: 0 },
      score: 0,
      dead: false,
      paused: false,
      rand: rand || Math.random,
    };
    g.food = freeCell(g);
    return g;
  }

  function occupied(g, cell) {
    return g.snake.some((s) => s.x === cell.x && s.y === cell.y);
  }

  function freeCell(g) {
    for (let i = 0; i < 400; i++) {
      const c = { x: Math.floor(g.rand() * g.cols), y: Math.floor(g.rand() * g.rows) };
      if (!occupied(g, c)) return c;
    }
    for (let y = 0; y < g.rows; y++) {
      for (let x = 0; x < g.cols; x++) {
        if (!occupied(g, { x, y })) return { x, y };
      }
    }
    return { x: 0, y: 0 };   // 384 cells of snake: they earned it
  }

  /** Queue a direction; a 180 into the current one is ignored, not fatal. */
  function turn(g, dir) {
    if (g.dead || g.paused || !DELTA[dir]) return g;
    const cur = g.pending || g.dir;
    if (OPPOSITE[cur] === dir) return g;
    g.pending = dir;
    return g;
  }

  /** One tick: move, eat, or die. Returns the same game object. */
  function step(g) {
    if (g.dead || g.paused) return g;
    if (g.pending) {
      g.dir = g.pending;
      g.pending = null;
    }
    const d = DELTA[g.dir];
    const head = { x: g.snake[0].x + d.x, y: g.snake[0].y + d.y };
    const wall = head.x < 0 || head.y < 0 || head.x >= g.cols || head.y >= g.rows;
    if (wall || occupied(g, head)) {
      g.dead = true;
      return g;
    }
    g.snake.unshift(head);
    if (head.x === g.food.x && head.y === g.food.y) {
      g.score++;
      g.food = freeCell(g);
    } else {
      g.snake.pop();
    }
    return g;
  }

  /** Faster as it goes, but never unplayable. */
  function tickMs(score) {
    return Math.max(70, 135 - score * 3);
  }

  root.AnubisSnake = { create, turn, step, tickMs, KEYS, DISMISS_KEYS, COLS, ROWS, DELTA, occupied };
  if (typeof module !== "undefined" && module.exports) {
    module.exports = { create, turn, step, tickMs, KEYS, DISMISS_KEYS, COLS, ROWS, DELTA, occupied };
  }
})(typeof globalThis !== "undefined" ? globalThis : this);
